# Milestone 1 requirements

| ID | Requirement | Verified by |
|----|-------------|-------------|
| R1 | Read monitor-mode captures with or without radiotap headers | `Fixtures.BurstGivesExactlyOneAlert`, `Fixtures.ReadsCapturesWithoutRadiotap` |
| R2 | Alert when 10 deauth frames for one BSSID arrive in under 1 second | `DeauthBurst.FiresOnTheThresholdFrame` |
| R3 | Threshold and window are configurable | `DeauthBurst.WindowEdgeIsExclusive` |
| R4 | One burst gives exactly one alert | `Fixtures.BurstGivesExactlyOneAlert`, `cli_prints_one_alert` |
| R5 | Normal traffic and counts below the threshold give no alert | `Fixtures.NormalTrafficIsQuiet`, `Fixtures.JustUnderThresholdIsQuiet` |
| R6 | Truncated or malformed frames never crash the engine or cause an alert | `Fixtures.TruncatedFramesAreSkipped`, `ParseMgmt.RejectsEveryTruncatedLength`, `fuzz_parse` |
| R7 | Memory stays bounded when an attacker randomizes BSSIDs | `DeauthBurst.BoundsMemoryUnderRandomBssids` |
