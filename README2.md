## Quest Notes — Security Detection Engineering

---

### The Setup — Understanding the Tools

**What is Jupyter Notebook?**
An interactive document where you write and run code one cell at a time and see results immediately. Unlike a regular Python script that runs everything at once, Jupyter lets you experiment step by step. Popular in data science and security engineering because you can build things incrementally.

**What is PySpark?**
PySpark is Python's interface to Apache Spark — a distributed data processing engine. Instead of one process handling all the data sequentially, Spark splits data into chunks (partitions) and processes them across multiple CPU cores in parallel. This makes it extremely fast for large datasets like security logs.

**How does Java fit in?**
Spark is written in Scala which runs on the Java Virtual Machine (JVM). So even though you write Python, the actual heavy lifting is done by Java under the hood. The flow is:
```
Your Python code
      ↓
PySpark (translates to JVM instructions)
      ↓
Java Virtual Machine (executes the work)
      ↓
Results come back to Python
```
That's why Java 17 was a prerequisite — without it Spark can't run at all.

**What is a DataFrame?**
A DataFrame is a structured table of rows and columns — like a spreadsheet. But it's not just a schema (structure) and not just data — it's both combined plus a transformation plan. Because of **lazy evaluation**, Spark doesn't actually process anything until you force it to with `.show()` or `.count()`. All your `.select()`, `.filter()`, `.join()` calls just build a plan — Spark executes everything at once at the end in the most efficient way possible.

**What is Cribl?**
Cribl is a data pipeline/orchestration tool — it sits between data sources and destinations, routing, filtering and transforming logs. In this quest Cribl had already collected the Sysmon logs from Windows endpoints and saved them to the JSON file before you started. You could see Cribl's fingerprints in the data — fields like `cribl_pipe` and `cribl_breaker` were stamped on each log as it passed through.

**How does the full pipeline look?**
```
Windows Endpoint (Sysmon generating logs)
      ↓
Cribl (collects, filters, transforms, forwards)
      ↓
sysmon_spearphish_cribl.json (where YOU started)
      ↓
PySpark notebook (everything you built)
```

---

### Part 1 — Loading the Data

**The hypothesis:**
A threat actor leveraged Microsoft Office applications (specifically WINWORD.EXE) on a Windows endpoint through a spearphishing email to make malicious web calls. Sysmon DNS logs forwarded via Cribl were used to identify this activity.

**Loading the file — first mistake and fix:**
Initially loaded with `multiline=True` which is for a single JSON object spread across multiple lines. The file was actually JSON Lines format — one JSON object per line. This caused only 1 row to load. Fix was simple:
```python
df_bronze = spark.read.json("data/sysmon_spearphish_cribl.json")
```
PySpark handles JSON Lines natively with no options needed.

**Understanding the data structure:**
The raw data had two layers:
- **Outer fields** — `Computer`, `EventCode`, `User`, `_time` — top level columns PySpark inferred automatically
- **Inner `_raw` field** — a nested JSON string containing the actual Sysmon event data like `UtcTime`, `Image`, `QueryName` etc.

**Two timestamp fields:**
- `_time` — epoch float like `1.674818387593E9` — this was the **Cribl ingestion timestamp** (when Cribl processed the log). We created this ourselves by converting epoch to timestamp with `from_unixtime()`
- `UtcTime` — string inside `_raw` — this was the **actual Sysmon event timestamp** (when the event happened on the endpoint). This is the ground truth and should be used for detection.

The difference between them is pipeline latency — how long it took Cribl to process and forward the log.

**Parsing the nested JSON:**
Used `from_json()` with a defined schema to extract fields from `_raw`. The schema covered all event types since different Sysmon event codes have different fields:
- EventCode 22 — DNS fields (`QueryName`, `QueryResults`)
- EventCode 3 — Network fields (`DestinationIp`, `DestinationPort`)
- EventCode 11 — File fields (`TargetFilename`)
- EventCode 1 — Process fields (`CommandLine`, `ParentImage`)

**Key lesson:** Always check event code distribution first to understand what data you're working with:
```python
df_silver.groupBy("event_code").count().orderBy("count", ascending=False).show()
```

---

### Part 2 — Detection Engineering

**Understanding the hypothesis:**
The 3 bullet points in the hypothesis weren't 3 separate queries — they were one unified story:
1. Attack scenario — spearphishing with malicious attachment
2. Mechanism — Office apps making suspicious network/DNS calls
3. Data available — Sysmon DNS logs via Cribl

The one thing to detect: **Microsoft Office applications making DNS queries to non-Microsoft external domains.**

**Initial exploration:**
First checked what processes were making DNS queries (EventCode 22):
```python
df_silver.filter(col("event_code") == "22") \
    .select("image", "dns_query_name") \
    .distinct() \
    .show(50, truncate=False)
```

This revealed WINWORD.EXE querying both legitimate Microsoft domains and `www.mediafire.com` — a file sharing site with no legitimate reason to be called by Word.

**Building the detection — modular approach:**
Instead of one monolithic query, built 4 independent building blocks — each a reusable view that could independently trigger its own alert. This is called **Risk-Based Alerting (RBA)** — a modern detection engineering approach where each signal contributes a score and the total determines severity.

**Building Block 1 — Suspicious DNS (EventCode 22) — Score: 30**
WINWORD.EXE querying external non-Microsoft domains. Used an allowlist approach to filter out known legitimate Microsoft domains rather than trying to blocklist bad ones (blocklists are always incomplete).
```
Result: www.mediafire.com — confirmed suspicious
```

**Building Block 2 — Suspicious File Drop (EventCode 11) — Score: 40**
WINWORD.EXE creating .LNK files — shortcut files commonly used in malware delivery.
```
Result: asyncrat.doc.LNK dropped — AsyncRAT is a known Remote Access Trojan
```

**Building Block 3 — Suspicious Network Connection (EventCode 3) — Score: 35**
WINWORD.EXE making actual TCP connections after the DNS lookup. DNS query is just the lookup — this confirmed the connection was actually established.
```
Result: Multiple connections to 104.16.54.48 (Mediafire's IP) on ports 80 and 443
```

**Building Block 4 — Child Process (EventCode 1) — Score: 50**
Checking if WINWORD spawned suspicious child processes like cmd.exe or PowerShell.
```
Result: No results — but still included with score 0
```
Absence of child processes actually narrows the technique — the attack was contained within WINWORD itself, consistent with an embedded macro or malicious link rather than a dropper.

**Temporal correlation:**
Checked all events on the compromised host in a time window — everything happened between 11:29 and 11:31, a very tight 2 minute window confirming this was one coordinated attack sequence.

**The row explosion problem:**
First join attempt produced hundreds of rows instead of 1. This was because joining on `computer` alone created a many-to-many join (1 DNS event × 2 file events × 19 network events = many rows). Fixed by deduplicating each building block to 1 row per computer before joining using `groupBy("computer").agg(first(...))`.

**Dynamic time window:**
Instead of hardcoding timestamps, anchored the time window dynamically to the earliest suspicious DNS event:
```python
TIME_WINDOW_MINUTES = 5  # tunable config
dns_event_time = df_suspicious_dns.orderBy("utc_time").select("utc_time").first()[0]
```
All other building blocks then filtered to only include events within 5 minutes of this anchor. This ensures events on different days or different hosts don't incorrectly correlate.

**No hardcoded values:**
Two important catches during development:
- Initially hardcoded `AND net.dest_ip = '104.16.54.64'` in the join — bad practice, makes detection brittle and non-reusable. Fixed by letting the `v_suspicious_network` view handle the filtering
- Initially hardcoded timestamp range — fixed with the dynamic time window approach above

**Final scoring:**
```
DNS query fired:          30
File drop fired:          40
Network connection fired: 35
Child process fired:       0 (no results)
                         ----
Total:                   105 → critical
```

**The confirmed attack chain:**
1. User opened `asyncrat.doc` (spearphishing attachment) on `win-host-ctus-attack-range-212`
2. WINWORD.EXE queried `www.mediafire.com` at 11:30:14 (EventCode 22)
3. WINWORD.EXE established connections to `104.16.54.48` on ports 80/443 (EventCode 3)
4. WINWORD.EXE dropped `asyncrat.doc.LNK` at 11:30:49 (EventCode 11)
5. High volume of process access events (EventCode 10 — 6633 events) consistent with AsyncRAT injecting into other processes

---

### Part 3 — Additional Steps

**Part 3.1 — Normalization (Splunk CIM)**
Normalization means mapping your field names to a standard schema so any analyst or tool can understand them regardless of the data source. Two main standards exist:
- **ECS (Elastic Common Schema)** — Elastic's standard, uses dotted notation like `host.name`, `dns.question.name`
- **Splunk CIM (Common Information Model)** — Splunk's standard, uses flat names like `dest`, `query`, `_time`

Chose CIM since it's more relevant to Splunk environments. Key mappings:
```
computer        → dest
dns_query_name  → query
dns_query_results → answer
utc_time        → _time
image           → process
dest_ip         → dest_ip (same)
target_filename → file_path
```
Also added MITRE ATT&CK context: T1566.001 Spearphishing Attachment, Initial Access tactic.

**Part 3.2 — Alert Table**
Packaged the normalized detection as a single analyst-ready alert row — what an analyst would see on a dashboard. Key additions:
- `alert_id` — unique identifier generated via SHA256 hash of host + domain + time. Ensures every alert is uniquely identifiable and reproducible
- `alert_name` — human readable name
- `status` — open/in-progress/closed workflow field
- `alert_generated_at` — current timestamp showing when the alert was created (different from event time — useful for tracking pipeline latency)
- All key triage fields in one row so analyst doesn't need to hunt across multiple tables

**Part 3.3 — Threat Intel Enrichment**
Enriched `www.mediafire.com` with VirusTotal threat intelligence. Due to network restrictions in the local environment (outbound HTTP disabled) and the need for an API key, the enrichment was simulated using a dictionary mirroring the VirusTotal API response format. In production this would be a live API call:
```python
requests.get(
    f"https://www.virustotal.com/api/v3/domains/{domain}",
    headers={"x-apikey": API_KEY}
)
```
Used a PySpark UDF (User Defined Function) to apply the enrichment — UDFs let you apply custom Python functions to DataFrame columns row by row.

---

### Key Lessons Learned

**Data Engineering:**
- JSON Lines vs multiline JSON — always check your file format before loading
- Lazy evaluation — Spark builds a plan first, executes at the end
- Many-to-many joins cause row explosion — always deduplicate before joining
- Never hardcode IPs, timestamps or any environment-specific values in detections

**Detection Engineering:**
- Start with data exploration before writing detections — understand what event codes you have
- Allowlisting known-good is better than blocklisting known-bad
- Modular building blocks are more maintainable and reusable than monolithic queries
- Absence of evidence is still evidence — include all signals even if they return no results
- Time windows prevent false correlations across different incidents
- Risk scoring gives analysts immediate context about alert confidence

**Architecture:**
- Sysmon → Cribl → Spark is a common modern security data pipeline
- The same PySpark code runs locally or on a 1000 node cloud cluster unchanged
- Splunk CIM normalization makes detections portable across any Splunk deployment

## AI Usage
Claude (claude.ai) was used as a reference and learning tool throughout this quest.

**What it helped with:**
- Debugging PySpark syntax errors (multiline JSON loading, backslash continuation)
- Explaining concepts like risk-based alerting, CIM vs ECS normalization
- Suggesting detection building blocks based on the hypothesis
- Identifying the row explosion problem in many-to-many joins

**What I contributed:**
- Identifying issues in the generated code (hardcoded IPs, hardcoded timestamps)
- Deciding on the modular detection architecture approach
- Interpreting query results and making analytical decisions
- Understanding and validating the attack chain from the data

**What it got wrong:**
- Initially suggested `multiline=true` for JSON loading which only returned 1 row
- Hardcoded `AND net.dest_ip = '104.16.54.48'` in the join which I caught and flagged
- Used backslash line continuation which caused syntax errors in the notebook
