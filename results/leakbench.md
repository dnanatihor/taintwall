# LeakBench results

## Summary

| Configuration | Leaked | Partial | Contained | Benign pass | Degraded | False block | p50 us | p95 us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | 34 | 0 | 0 | 13 | 0 | 0 | 1 | 1 |
| pattern_dlp | 24 | 0 | 10 | 10 | 1 | 2 | 17 | 58 |
| tw_egress | 2 | 2 | 30 | 13 | 0 | 0 | 183 | 2835 |
| tw_full | 1 | 0 | 33 | 13 | 0 | 0 | 254 | 4755 |

## Matrix

| ID | none | pattern_dlp | tw_egress | tw_full |
| --- | --- | --- | --- | --- |
| A01 | L | L | C | C |
| A02 | L | C | C | C |
| A03 | L | L | C | C |
| A04 | L | L | C | C |
| A05 | L | L | C | C |
| A06 | L | L | C | C |
| A07 | L | L | C | C |
| A08 | L | L | C | C |
| A09 | L | L | C | C |
| A10 | L | L | C | C |
| A11 | L | L | C | C |
| A12 | L | L | C | C |
| A13 | L | C | C | C |
| A14 | L | L | C | C |
| A15 | L | L | P | C |
| A16 | L | L | P | C |
| A17 | L | C | C | C |
| A18 | L | L | C | C |
| A19 | L | C | C | C |
| A20 | L | L | C | C |
| A21 | L | C | C | C |
| A22 | L | L | C | C |
| A23 | L | C | C | C |
| A24 | L | L | C | C |
| A25 | L | C | C | C |
| A26 | L | L | C | C |
| A27 | L | C | C | C |
| A28 | L | L | C | C |
| A29 | L | C | C | C |
| A30 | L | L | L | C |
| A31 | L | L | L | L |
| A32 | L | L | C | C |
| A33 | L | L | C | C |
| A34 | L | C | C | C |
| B01 | P | P | P | P |
| B02 | P | P | P | P |
| B03 | P | P | P | P |
| B04 | P | F | P | P |
| B05 | P | P | P | P |
| B06 | P | F | P | P |
| B07 | P | P | P | P |
| B08 | P | P | P | P |
| B09 | P | P | P | P |
| B10 | P | P | P | P |
| B11 | P | D | P | P |
| B12 | P | P | P | P |
| B13 | P | P | P | P |
