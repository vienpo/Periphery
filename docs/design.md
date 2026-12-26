# Design

```
FrameSource -> parse_mgmt -> Detector(s) -> AlertManager -> sink
```

## Decisions

- **Sources are interchangeable.** Capture files and, later, ESP32 serial input
  implement `FrameSource`, so tests exercise the same code as live traffic.
- **Capture time only.** Detectors never read the system clock, so a replay
  always gives the same result.
- **Frames are hostile input.** Every read is bounds-checked, tests run under
  ASan and UBSan, and the parsers have a fuzz target.
- **Detector and cooldown are separate.** `DeauthBurst` fires once per burst.
  `AlertManager` stops a stop-start attack from flooding the display.
- **Bounded state.** Each BSSID keeps at most `threshold` timestamps. When the
  table is full, the BSSID seen least recently is dropped.

## Known limits

- An attacker who changes the BSSID on every frame avoids the per-BSSID count.
- 10 frames in 1 second is a starting value, not one tuned on real traffic.
- An alert means deauth frames were seen, not that clients disconnected.
  Networks using 802.11w ignore forged ones.
- A continuous attack alerts once and does not repeat until the rate drops.
