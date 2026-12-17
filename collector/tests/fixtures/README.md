# TEST FIXTURES — NOT REAL THREAT INTELLIGENCE

Every file here is synthetic test data for the ThreatIntFlux collector tests.
CVE identifiers use the reserved-looking year 2099, domains use `.example`
and `.test`, and IPs use documentation ranges where a parser allows it.
Snapshots built from these fixtures carry `generator.mode = "test-fixture"`
and the publisher refuses to publish them without `--allow-fixture`.
