# Integration roadmap
1. Collect a small, redacted web access-log export from an authorized lab.
2. Compare Python row counts to Filebeat -> Logstash -> Elasticsearch.
3. Define mappings for timestamp, source, HTTP status and resource path; validate types before indexing.
4. Build a Kibana visualization of status breakdown and denied requests by source and time.
5. Optionally use MongoDB for flexible event metadata and compare query semantics.
6. Compare counts and inspect malformed input; document index retention and access controls.

Acceptance criteria: replay known fixture, reconcile counts in all systems, test malformed input, document latency and retention, capture redacted screenshots. No live service validation has been performed for this version.
