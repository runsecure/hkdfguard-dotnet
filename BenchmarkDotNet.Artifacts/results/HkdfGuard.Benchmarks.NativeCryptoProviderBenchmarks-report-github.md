```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz, 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method                 | PayloadSize | Algorithm        | Storage         | Mean         | Error      | StdDev     | Median       | Gen0     | Gen1     | Gen2     | Allocated |
|----------------------- |------------ |----------------- |---------------- |-------------:|-----------:|-----------:|-------------:|---------:|---------:|---------:|----------:|
| **Encrypt**                | **32**          | **Aes256Gcm**        | **KeyFile**         |     **5.519 μs** |  **0.1082 μs** |  **0.1716 μs** |     **5.475 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | KeyFile         |     4.677 μs |  0.0354 μs |  0.0296 μs |     4.676 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | KeyFile         |    12.610 μs |  0.1753 μs |  0.1554 μs |    12.618 μs |   0.1068 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **Aes256Gcm**        | **NativeEphemeral** |     **5.278 μs** |  **0.1022 μs** |  **0.1466 μs** |     **5.278 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | NativeEphemeral |     4.312 μs |  0.0633 μs |  0.0561 μs |     4.293 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | NativeEphemeral |    11.805 μs |  0.2318 μs |  0.2380 μs |    11.692 μs |   0.1068 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **KeyFile**         |     **8.304 μs** |  **0.0939 μs** |  **0.0878 μs** |     **8.288 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | KeyFile         |     7.429 μs |  0.1014 μs |  0.0899 μs |     7.395 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | KeyFile         |    18.482 μs |  0.1735 μs |  0.1623 μs |    18.491 μs |   0.0916 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **NativeEphemeral** |     **7.902 μs** |  **0.0608 μs** |  **0.0568 μs** |     **7.891 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | NativeEphemeral |     7.111 μs |  0.1020 μs |  0.0852 μs |     7.113 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | NativeEphemeral |    17.618 μs |  0.3445 μs |  0.3829 μs |    17.504 μs |   0.0916 |        - |        - |     336 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **KeyFile**         |     **9.521 μs** |  **0.1689 μs** |  **0.1411 μs** |     **9.491 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | KeyFile         |     8.923 μs |  0.0582 μs |  0.0486 μs |     8.914 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | KeyFile         |    40.983 μs |  0.4103 μs |  0.3637 μs |    40.910 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **NativeEphemeral** |     **8.875 μs** |  **0.0840 μs** |  **0.0745 μs** |     **8.871 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | NativeEphemeral |     8.567 μs |  0.0946 μs |  0.0838 μs |     8.556 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | NativeEphemeral |    42.346 μs |  0.8423 μs |  1.6627 μs |    42.214 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **KeyFile**         |    **13.031 μs** |  **0.1704 μs** |  **0.1594 μs** |    **12.975 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | KeyFile         |    12.736 μs |  0.2189 μs |  0.3472 μs |    12.555 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | KeyFile         |    47.611 μs |  0.8870 μs |  0.8711 μs |    47.424 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **NativeEphemeral** |    **12.620 μs** |  **0.1656 μs** |  **0.1468 μs** |    **12.607 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | NativeEphemeral |    12.229 μs |  0.2343 μs |  0.2191 μs |    12.197 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | NativeEphemeral |    47.292 μs |  0.9198 μs |  1.1633 μs |    46.932 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **KeyFile**         |   **258.869 μs** |  **4.6431 μs** |  **4.1160 μs** |   **257.438 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | KeyFile         |   275.153 μs |  4.3602 μs |  3.6409 μs |   275.409 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | KeyFile         | 2,269.676 μs | 43.8624 μs | 36.6271 μs | 2,265.315 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **NativeEphemeral** |   **257.877 μs** |  **2.4114 μs** |  **2.2556 μs** |   **258.265 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | NativeEphemeral |   284.418 μs |  4.7221 μs |  6.1401 μs |   283.352 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | NativeEphemeral | 2,276.726 μs | 33.2015 μs | 29.4322 μs | 2,275.122 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **KeyFile**         |   **324.660 μs** |  **6.4058 μs** | **14.0609 μs** |   **320.413 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | KeyFile         |   337.354 μs |  4.4335 μs |  3.7022 μs |   337.592 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | KeyFile         | 2,356.324 μs | 44.5610 μs | 41.6824 μs | 2,352.944 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **NativeEphemeral** |   **317.167 μs** |  **4.4595 μs** |  **3.9533 μs** |   **316.782 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | NativeEphemeral |   335.467 μs |  3.5316 μs |  2.9490 μs |   335.366 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | NativeEphemeral | 2,360.852 μs | 39.1445 μs | 40.1986 μs | 2,356.457 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
