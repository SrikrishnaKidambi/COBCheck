# Table 5.1: cross-program vs intra-program recall

Held-out seed 2; tolerance [5] lines; slot-level recall from the saved scores. D1: R1/R1B and R4/R4B are separate detections; R1 and R4 are scored against Art. 5(1)(f), R1B and R4B against Art. 32.

| System | Arm | Cross recall | Cross tp/n | Intra recall | Intra tp/n | Gap (intra−cross) |
|---|---|---|---|---|---|---|
| genapp | Arm 1 llm-only | 0.50 | 3/6 | 0.56 | 48/85 | 0.06 |
| genapp | Arm 2 flow-only | 0.50 | 3/6 | 0.89 | 34/38 | 0.39 |
| genapp | Arm 3 full | 1.00 | 6/6 | 0.94 | 80/85 | -0.06 |
| genapp | Arm 4 hybrid | 0.67 | 4/6 | 0.74 | 63/85 | 0.07 |
| genapp | extra: llm-flow-only | 0.83 | 5/6 | 0.50 | 19/38 | -0.33 |
| carddemo | Arm 1 llm-only | 0.25 | 2/8 | 0.55 | 48/88 | 0.30 |
| carddemo | Arm 2 flow-only | 0.50 | 4/8 | 0.93 | 37/40 | 0.43 |
| carddemo | Arm 3 full | 1.00 | 8/8 | 0.97 | 85/88 | -0.03 |
| carddemo | Arm 4 hybrid | 0.62 | 5/8 | 0.90 | 79/88 | 0.27 |
| carddemo | extra: llm-flow-only | 0.62 | 5/8 | 0.47 | 19/40 | -0.15 |
| cbsa | Arm 1 llm-only | 0.00 | 0/8 | 0.42 | 40/96 | 0.42 |
| cbsa | Arm 2 flow-only | 0.50 | 4/8 | 0.86 | 38/44 | 0.36 |
| cbsa | Arm 3 full | 0.88 | 7/8 | 0.91 | 87/96 | 0.03 |
| cbsa | Arm 4 hybrid | 0.75 | 6/8 | 0.71 | 68/96 | -0.04 |
| cbsa | extra: llm-flow-only | 0.50 | 4/8 | 0.34 | 15/44 | -0.16 |
| all | Arm 1 llm-only | 0.23 | 5/22 | 0.51 | 136/269 | 0.28 |
| all | Arm 2 flow-only | 0.50 | 11/22 | 0.89 | 109/122 | 0.39 |
| all | Arm 3 full | 0.95 | 21/22 | 0.94 | 252/269 | -0.02 |
| all | Arm 4 hybrid | 0.68 | 15/22 | 0.78 | 210/269 | 0.10 |
| all | extra: llm-flow-only | 0.64 | 14/22 | 0.43 | 53/122 | -0.20 |
