| case | target | runs | IOPS median (min-max) | MiB/s median | avg latency ms median (min-max) | load1 (min-max) |
|---|---|---|---|---|---|---|
| r4k-qd1 | winrbd | 3 | 237 (2-240) | 0.92 | 4.12 (4.07-4.19) | 8-59 |
| r4k-qd1 | wnbd | 3 | 140 (74-160) | 0.55 | 7.09 (6.22-13.46) | 8-53 |
| w4k-qd1 | winrbd | 3 | 101 (84-103) | 0.39 | 9.86 (9.64-11.78) | 36-46 |
| w4k-qd1 | wnbd | 3 | 174 (166-223) | 0.68 | 5.94 (4.42-7.02) | 33-45 |
| r4k-qd32 | winrbd | 3 | 1341 (1297-1542) | 5.24 | 23.23 (20.22-23.75) | 20-30 |
| r4k-qd32 | wnbd | 3 | 474 (221-508) | 1.85 | 60.23 (58.45-142.03) | 23-29 |
| w4k-qd32 | winrbd | 3 | 582 (569-943) | 2.27 | 52.78 (35.87-58.39) | 17-20 |
| w4k-qd32 | wnbd | 3 | 498 (476-543) | 1.94 | 58.01 (53.70-60.63) | 16-18 |
| r64k-seq | winrbd | 3 | 161 (153-184) | 10.06 | 49.22 (43.17-51.71) | 12-15 |
| r64k-seq | wnbd | 3 | 265 (169-282) | 16.59 | 29.69 (27.94-29.90) | 11-17 |
| w64k-seq | winrbd | 3 | 256 (255-258) | 15.99 | 30.94 (30.67-31.19) | 11-14 |
| w64k-seq | wnbd | 3 | 312 (158-330) | 19.49 | 23.84 (22.31-43.30) | 11-16 |
| r1m-seq | winrbd | 3 | 28 (27-28) | 27.63 | 145.24 (142.56-150.62) | 8-10 |
| r1m-seq | wnbd | 3 | 30 (2-30) | 29.55 | 134.98 (134.44-250.25) | 9-39 |
| w1m-seq | winrbd | 3 | 14 (13-19) | 13.64 | 282.80 (207.04-324.11) | 31-35 |
| w1m-seq | wnbd | 3 | 10 (7-18) | 9.90 | 401.66 (219.61-581.07) | 33-35 |

r4k-qd1    not distinguishable: the median difference of 97 IOPS is inside the spread of 238
w4k-qd1    wnbd higher: median 174 against 101 IOPS, a difference of 73 above the wider spread of 58
r4k-qd32   winrbd higher: median 1341 against 474 IOPS, a difference of 867 above the wider spread of 287
w4k-qd32   not distinguishable: the median difference of 85 IOPS is inside the spread of 374
r64k-seq   not distinguishable: the median difference of 104 IOPS is inside the spread of 113
w64k-seq   not distinguishable: the median difference of 56 IOPS is inside the spread of 172
r1m-seq    not distinguishable: the median difference of 2 IOPS is inside the spread of 27
w1m-seq    not distinguishable: the median difference of 4 IOPS is inside the spread of 11
