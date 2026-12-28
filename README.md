# Cross-Platform Benchmark Results

This branch records automated cross-platform `TestE2EMicroBench` latency and host CPU utilization results.

## Latest Summary by Platform and Backend

| Target | Backend | Commit | `host_new` | `getpid` | `open_close` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `linux/amd64` | `systrap` | `52c842d1` | 2.93 ms | 2.9 us (104%) | 10.9 us (116%) | 15.3 us (114%) | 5.0 us (108%) | 2.09 ms (185%) | 519.0 us (127%) | 0.2% CPU |
| `linux/arm64` | `systrap` | `52c842d1` | 2.83 ms | 3.1 us (102%) | 11.0 us (112%) | 15.4 us (109%) | 5.1 us (105%) | 1.94 ms (178%) | 716.3 us (117%) | 0.3% CPU |
| `windows/amd64` | `systrap` | `52c842d1` | 62.66 ms | 746 ns (99%) | 6.2 us (107%) | 64.6 us (103%) | 51.6 us (118%) | 10.67 ms (118%) | 7.14 ms (84%) | 3.8% CPU |
| `windows/amd64` | `whpx` | `52c842d1` | 19.26 ms | 36.9 us (104%) | 81.7 us (124%) | 138.3 us (186%) | 109.2 us (198%) | 1.21 ms (193%) | 2.97 ms (126%) | 0.8% CPU |
| `windows/arm64` | `systrap` | `52c842d1` | 78.36 ms | 930 ns (98%) | 4.8 us (111%) | 26.2 us (119%) | 22.7 us (124%) | 10.17 ms (39%) | 7.26 ms (25%) | 0.8% CPU |

## Historical Trend (Last 10 Runs per Target)

### `linux/amd64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-28T23:10:30Z` | `52c842d1` | 2.9 us (104%) | 15.3 us (114%) | 5.0 us (108%) | 2.09 ms (185%) | 519.0 us (127%) | 0.2% CPU | 0 |
| `2026-12-28T14:06:51Z` | `28d96f97` | 2.7 us (103%) | 12.7 us (112%) | 3.7 us (105%) | 2.10 ms (175%) | 348.2 us (126%) | 0.4% CPU | 0 |
| `2026-12-27T01:45:55Z` | `28d96f97` | 2.5 us (103%) | 11.8 us (113%) | 3.4 us (105%) | 2.01 ms (172%) | 314.9 us (124%) | 0.3% CPU | 0 |
| `2026-12-26T22:03:20Z` | `67dc8690` | 2.3 us (103%) | 11.0 us (120%) | 3.7 us (107%) | 2.02 ms (176%) | 412.8 us (126%) | 0.2% CPU | 0 |

### `linux/arm64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-28T23:10:30Z` | `52c842d1` | 3.1 us (102%) | 15.4 us (109%) | 5.1 us (105%) | 1.94 ms (178%) | 716.3 us (117%) | 0.3% CPU | 0 |
| `2026-12-28T14:06:51Z` | `28d96f97` | 3.1 us (102%) | 15.4 us (108%) | 4.8 us (105%) | 2.09 ms (177%) | 711.7 us (116%) | 0.3% CPU | 0 |
| `2026-12-27T01:45:55Z` | `28d96f97` | 3.2 us (101%) | 15.9 us (108%) | 4.9 us (105%) | 2.01 ms (178%) | 744.6 us (116%) | 0.3% CPU | 0 |
| `2026-12-26T22:03:20Z` | `67dc8690` | 3.1 us (102%) | 16.3 us (113%) | 5.2 us (104%) | 2.25 ms (176%) | 816.7 us (117%) | 0.3% CPU | 0 |

### `windows/amd64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-28T23:10:30Z` | `52c842d1` | 746 ns (99%) | 64.6 us (103%) | 51.6 us (118%) | 10.67 ms (118%) | 7.14 ms (84%) | 3.8% CPU | 0 |
| `2026-12-28T14:06:51Z` | `28d96f97` | 559 ns (91%) | 79.0 us (119%) | 67.6 us (110%) | 11.20 ms (122%) | 7.51 ms (73%) | 3.1% CPU | 0 |
| `2026-12-27T01:45:55Z` | `28d96f97` | 520 ns (95%) | 45.5 us (113%) | 41.8 us (110%) | 8.18 ms (126%) | 5.28 ms (77%) | 0.8% CPU | 0 |
| `2026-12-26T22:03:20Z` | `67dc8690` | 573 ns (99%) | 76.6 us (106%) | 65.2 us (111%) | 11.22 ms (128%) | 7.34 ms (66%) | 2.3% CPU | 0 |

### `windows/amd64` (`whpx`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-28T23:10:30Z` | `52c842d1` | 36.9 us (104%) | 138.3 us (186%) | 109.2 us (198%) | 1.21 ms (193%) | 2.97 ms (126%) | 0.8% CPU | 0 |
| `2026-12-28T14:06:51Z` | `28d96f97` | 15.7 us (108%) | 135.3 us (158%) | 112.0 us (165%) | 1.07 ms (208%) | 1.65 ms (120%) | 0.0% CPU | 0 |
| `2026-12-27T01:45:55Z` | `28d96f97` | 11.8 us (106%) | 80.7 us (156%) | 68.5 us (145%) | 616.6 us (192%) | 1.21 ms (124%) | 0.0% CPU | 0 |
| `2026-12-26T22:03:20Z` | `67dc8690` | 15.7 us (102%) | 133.1 us (155%) | 108.7 us (163%) | 928.7 us (200%) | 1.59 ms (136%) | 0.0% CPU | 0 |

### `windows/arm64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-28T23:10:30Z` | `52c842d1` | 930 ns (98%) | 26.2 us (119%) | 22.7 us (124%) | 10.17 ms (39%) | 7.26 ms (25%) | 0.8% CPU | 0 |
| `2026-12-28T14:06:51Z` | `28d96f97` | 1.0 us (74%) | 32.7 us (100%) | 26.9 us (115%) | 14.82 ms (33%) | 20.85 ms (17%) | 1.6% CPU | 0 |
| `2026-12-27T01:45:55Z` | `28d96f97` | 1.0 us (94%) | 24.6 us (107%) | 21.4 us (112%) | 14.22 ms (30%) | 7.43 ms (26%) | 0.8% CPU | 0 |
| `2026-12-26T22:03:20Z` | `67dc8690` | 978 ns (90%) | 34.1 us (114%) | 27.2 us (116%) | 18.46 ms (31%) | 15.48 ms (22%) | 0.8% CPU | 0 |

