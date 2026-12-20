```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz (Max: 0.40GHz), 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method                 | PayloadSize | Algorithm        | Storage         | Mean         | Error      | StdDev     | Median       | Gen0     | Gen1     | Gen2     | Allocated |
|----------------------- |------------ |----------------- |---------------- |-------------:|-----------:|-----------:|-------------:|---------:|---------:|---------:|----------:|
| **Encrypt**                | **32**          | **Aes256Gcm**        | **KeyFile**         |     **5.362 μs** |  **0.0355 μs** |  **0.0314 μs** |     **5.365 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | KeyFile         |     4.590 μs |  0.0439 μs |  0.0411 μs |     4.597 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | KeyFile         |    12.168 μs |  0.1352 μs |  0.1265 μs |    12.152 μs |   0.1068 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **Aes256Gcm**        | **NativeEphemeral** |     **4.994 μs** |  **0.0362 μs** |  **0.0321 μs** |     **4.991 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | NativeEphemeral |     4.138 μs |  0.0439 μs |  0.0411 μs |     4.124 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | NativeEphemeral |    11.319 μs |  0.1206 μs |  0.1069 μs |    11.295 μs |   0.1068 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **KeyFile**         |     **8.162 μs** |  **0.0685 μs** |  **0.0640 μs** |     **8.137 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | KeyFile         |     7.336 μs |  0.0657 μs |  0.0615 μs |     7.347 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | KeyFile         |    17.881 μs |  0.1709 μs |  0.1598 μs |    17.819 μs |   0.0916 |        - |        - |     336 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **NativeEphemeral** |     **7.763 μs** |  **0.0702 μs** |  **0.0657 μs** |     **7.778 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | NativeEphemeral |     6.902 μs |  0.0084 μs |  0.0066 μs |     6.901 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | NativeEphemeral |    17.132 μs |  0.2460 μs |  0.2180 μs |    17.106 μs |   0.0916 |        - |        - |     336 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **KeyFile**         |     **9.276 μs** |  **0.1841 μs** |  **0.3412 μs** |     **9.169 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | KeyFile         |     8.563 μs |  0.0714 μs |  0.0633 μs |     8.538 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | KeyFile         |    40.524 μs |  0.6301 μs |  0.7004 μs |    40.612 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **NativeEphemeral** |     **9.215 μs** |  **0.1809 μs** |  **0.3168 μs** |     **9.120 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | NativeEphemeral |     8.281 μs |  0.0305 μs |  0.0238 μs |     8.279 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | NativeEphemeral |    39.570 μs |  0.1253 μs |  0.0978 μs |    39.542 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **KeyFile**         |    **12.534 μs** |  **0.0433 μs** |  **0.0384 μs** |    **12.527 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | KeyFile         |    12.180 μs |  0.0388 μs |  0.0303 μs |    12.172 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | KeyFile         |    47.040 μs |  0.9089 μs |  1.2741 μs |    46.309 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **NativeEphemeral** |    **12.206 μs** |  **0.0403 μs** |  **0.0337 μs** |    **12.213 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | NativeEphemeral |    11.722 μs |  0.0560 μs |  0.0496 μs |    11.707 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | NativeEphemeral |    45.785 μs |  0.4776 μs |  0.3988 μs |    45.666 μs |   1.3428 |        - |        - |    4312 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **KeyFile**         |   **247.791 μs** |  **0.4671 μs** |  **0.4141 μs** |   **247.727 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | KeyFile         |   266.604 μs |  0.3834 μs |  0.3398 μs |   266.541 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | KeyFile         | 2,199.967 μs | 31.6846 μs | 26.4581 μs | 2,195.759 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **NativeEphemeral** |   **249.304 μs** |  **1.1614 μs** |  **1.0864 μs** |   **249.493 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | NativeEphemeral |   266.387 μs |  0.2492 μs |  0.1945 μs |   266.399 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | NativeEphemeral | 2,171.169 μs | 10.9728 μs |  9.7271 μs | 2,167.351 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **KeyFile**         |   **306.432 μs** |  **0.5663 μs** |  **0.5297 μs** |   **306.429 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | KeyFile         |   330.906 μs |  6.5405 μs |  8.5045 μs |   326.220 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | KeyFile         | 2,255.542 μs |  5.2878 μs |  4.4156 μs | 2,256.398 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **NativeEphemeral** |   **311.451 μs** |  **6.0237 μs** |  **6.9369 μs** |   **307.357 μs** |        **-** |        **-** |        **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | NativeEphemeral |   330.167 μs |  5.8762 μs |  5.4966 μs |   327.351 μs |        - |        - |        - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | NativeEphemeral | 2,243.324 μs |  7.1112 μs |  6.6518 μs | 2,245.190 μs | 164.0625 | 164.0625 | 164.0625 |  655982 B |
