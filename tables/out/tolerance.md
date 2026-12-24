# Table 5.3: tolerance sensitivity

Every saved output rescored at tolerance [3, 5, 10] (lines; same for all arms). R = recall, P = precision (overall slots). D1: R1/R1B and R4/R4B are separate detections; R1 and R4 are scored against Art. 5(1)(f), R1B and R4B against Art. 32.

| System | Arm | tol 3: R / P / cross R | tol 5: R / P / cross R | tol 10: R / P / cross R |
|---|---|---|---|---|
| carddemo | Arm 2 flow-only | 0.85 / 1.00 / 0.50 | 0.85 / 1.00 / 0.50 | 0.88 / 1.00 / 0.50 |
| carddemo | Arm 3 full | 0.97 / 1.00 / 1.00 | 0.97 / 1.00 / 1.00 | 0.98 / 1.00 / 1.00 |
| cbsa | Arm 2 flow-only | 0.81 / 1.00 / 0.50 | 0.81 / 1.00 / 0.50 | 0.79 / 1.00 / 0.50 |
| cbsa | Arm 3 full | 0.90 / 1.00 / 0.88 | 0.90 / 1.00 / 0.88 | 0.88 / 1.00 / 0.88 |
| genapp | Arm 2 flow-only | 0.84 / 0.95 / 0.50 | 0.84 / 0.95 / 0.50 | 0.86 / 0.95 / 0.67 |
| genapp | Arm 3 full | 0.95 / 0.96 / 1.00 | 0.95 / 0.95 / 1.00 | 0.95 / 0.95 / 1.00 |
| all | Arm 2 flow-only | 0.83 / 0.98 / 0.50 | 0.83 / 0.98 / 0.50 | 0.84 / 0.98 / 0.55 |
| all | Arm 3 full | 0.94 / 0.99 / 0.95 | 0.94 / 0.98 / 0.95 | 0.93 / 0.98 / 0.95 |

Conclusions checked: rule-arm ranking by recall and by precision, flow-arm ranking by recall, and the sign of the cross/intra recall gap per arm.

| System | Conclusions unchanged across tolerances |
|---|---|
| carddemo | yes |
| cbsa | yes |
| genapp | yes |
| all | yes |
