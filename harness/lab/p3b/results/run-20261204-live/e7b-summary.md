| case | target | runs | IOPS median (min-max) | MiB/s median | avg latency ms median (min-max) | load1 (min-max) |
|---|---|---|---|---|---|---|
| w4k-qd1 | winrbd | 5 | 188 (174-190) | 0.73 | 5.29 (5.24-5.70) | 2-7 |
| w4k-qd1 | wnbd | 5 | 294 (294-304) | 1.15 | 3.35 (3.25-3.36) | 3-7 |
| r4k-qd1 | winrbd | 5 | 341 (261-341) | 1.33 | 2.91 (2.90-3.80) | 2-3 |
| r4k-qd1 | wnbd | 5 | 200 (188-234) | 0.78 | 4.96 (4.25-5.29) | 2-3 |
| w4k-qd32 | winrbd | 5 | 881 (828-1056) | 3.44 | 36.15 (30.04-38.37) | 4-7 |
| w4k-qd32 | wnbd | 5 | 540 (533-634) | 2.11 | 52.16 (45.44-54.15) | 6-7 |
| r64k-seq | winrbd | 5 | 262 (251-293) | 16.39 | 30.49 (27.23-31.64) | 4-6 |
| r64k-seq | wnbd | 5 | 346 (326-362) | 21.62 | 22.84 (21.83-24.27) | 5-6 |

w4k-qd1    wnbd higher: median 294 against 188 IOPS, a difference of 106 above the wider spread of 16
r4k-qd1    winrbd higher: median 341 against 200 IOPS, a difference of 140 above the wider spread of 80
w4k-qd32   winrbd higher: median 881 against 540 IOPS, a difference of 341 above the wider spread of 228
r64k-seq   wnbd higher: median 346 against 262 IOPS, a difference of 84 above the wider spread of 42
