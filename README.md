# Cross-Platform Benchmark Results

This branch records automated cross-platform `TestE2EMicroBench` latency and host CPU utilization results.

## Latest Summary by Platform and Backend

| Target | Backend | Commit | `host_new` | `getpid` | `open_close` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `linux/amd64` | `systrap` | `67dc8690` | 845.3 us | 2.3 us (103%) | 7.4 us (114%) | 11.0 us (120%) | 3.7 us (107%) | 2.02 ms (176%) | 412.8 us (126%) | 0.2% CPU |
| `linux/arm64` | `systrap` | `67dc8690` | 2.61 ms | 3.1 us (102%) | 10.9 us (112%) | 16.3 us (113%) | 5.2 us (104%) | 2.25 ms (176%) | 816.7 us (117%) | 0.3% CPU |
| `windows/amd64` | `systrap` | `67dc8690` | 65.58 ms | 573 ns (99%) | 5.0 us (105%) | 76.6 us (106%) | 65.2 us (111%) | 11.22 ms (128%) | 7.34 ms (66%) | 2.3% CPU |
| `windows/amd64` | `whpx` | `67dc8690` | 20.88 ms | 15.7 us (102%) | 40.8 us (128%) | 133.1 us (155%) | 108.7 us (163%) | 928.7 us (200%) | 1.59 ms (136%) | 0.0% CPU |
| `windows/arm64` | `systrap` | `67dc8690` | 136.83 ms | 978 ns (90%) | 5.6 us (109%) | 34.1 us (114%) | 27.2 us (116%) | 18.46 ms (31%) | 15.48 ms (22%) | 0.8% CPU |

## Historical Trend (Last 10 Runs per Target)

### `linux/amd64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-26T22:03:20Z` | `67dc8690` | 2.3 us (103%) | 11.0 us (120%) | 3.7 us (107%) | 2.02 ms (176%) | 412.8 us (126%) | 0.2% CPU | 0 |

### `linux/arm64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-26T22:03:20Z` | `67dc8690` | 3.1 us (102%) | 16.3 us (113%) | 5.2 us (104%) | 2.25 ms (176%) | 816.7 us (117%) | 0.3% CPU | 0 |

### `windows/amd64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-26T22:03:20Z` | `67dc8690` | 573 ns (99%) | 76.6 us (106%) | 65.2 us (111%) | 11.22 ms (128%) | 7.34 ms (66%) | 2.3% CPU | 0 |

### `windows/amd64` (`whpx`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-26T22:03:20Z` | `67dc8690` | 15.7 us (102%) | 133.1 us (155%) | 108.7 us (163%) | 928.7 us (200%) | 1.59 ms (136%) | 0.0% CPU | 0 |

### `windows/arm64` (`systrap`)

| Timestamp (UTC) | Commit | `getpid` | `pipe_pingpong` | `futex_pingpong` | `fork_wait` | `fork_exec_true` | `shm_sparse_idle` | Failures |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-26T22:03:20Z` | `67dc8690` | 978 ns (90%) | 34.1 us (114%) | 27.2 us (116%) | 18.46 ms (31%) | 15.48 ms (22%) | 0.8% CPU | 0 |

