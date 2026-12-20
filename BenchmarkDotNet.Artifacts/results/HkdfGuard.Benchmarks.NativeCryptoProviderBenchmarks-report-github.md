```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz, 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method                 | PayloadSize | Algorithm        | Storage         | Mean       | Error      | StdDev     | Gen0    | Gen1    | Gen2    | Allocated |
|----------------------- |------------ |----------------- |---------------- |-----------:|-----------:|-----------:|--------:|--------:|--------:|----------:|
| **Encrypt**                | **32**          | **Aes256Gcm**        | **KeyFile**         |   **5.421 μs** |  **0.0795 μs** |  **0.0664 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | KeyFile         |   4.610 μs |  0.0528 μs |  0.0468 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | KeyFile         |  11.415 μs |  0.0820 μs |  0.0727 μs |  0.0610 |       - |       - |     200 B |
| **Encrypt**                | **32**          | **Aes256Gcm**        | **NativeEphemeral** |   **5.072 μs** |  **0.0361 μs** |  **0.0338 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 32          | Aes256Gcm        | NativeEphemeral |   4.248 μs |  0.0515 μs |  0.0482 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 32          | Aes256Gcm        | NativeEphemeral |  10.307 μs |  0.1794 μs |  0.1590 μs |  0.0610 |       - |       - |     200 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **KeyFile**         |   **8.171 μs** |  **0.0341 μs** |  **0.0302 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | KeyFile         |   7.375 μs |  0.0460 μs |  0.0359 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | KeyFile         |  17.035 μs |  0.1033 μs |  0.0916 μs |  0.0610 |       - |       - |     200 B |
| **Encrypt**                | **32**          | **ChaCha20Poly1305** | **NativeEphemeral** |   **7.886 μs** |  **0.1526 μs** |  **0.1567 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 32          | ChaCha20Poly1305 | NativeEphemeral |   6.999 μs |  0.0682 μs |  0.0638 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 32          | ChaCha20Poly1305 | NativeEphemeral |  15.988 μs |  0.1424 μs |  0.1189 μs |  0.0610 |       - |       - |     200 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **KeyFile**         |   **9.305 μs** |  **0.0752 μs** |  **0.0628 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | KeyFile         |   8.957 μs |  0.0604 μs |  0.0565 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | KeyFile         |  21.689 μs |  0.3039 μs |  0.3121 μs |  0.8850 |       - |       - |    2848 B |
| **Encrypt**                | **1024**        | **Aes256Gcm**        | **NativeEphemeral** |   **8.959 μs** |  **0.1264 μs** |  **0.1121 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 1024        | Aes256Gcm        | NativeEphemeral |   8.678 μs |  0.0497 μs |  0.0441 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 1024        | Aes256Gcm        | NativeEphemeral |  20.587 μs |  0.1691 μs |  0.1320 μs |  0.8850 |       - |       - |    2848 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **KeyFile**         |  **12.751 μs** |  **0.1065 μs** |  **0.0997 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | KeyFile         |  12.370 μs |  0.1136 μs |  0.1007 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | KeyFile         |  27.508 μs |  0.4986 μs |  0.4420 μs |  0.8850 |       - |       - |    2848 B |
| **Encrypt**                | **1024**        | **ChaCha20Poly1305** | **NativeEphemeral** |  **12.353 μs** |  **0.0970 μs** |  **0.0860 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 1024        | ChaCha20Poly1305 | NativeEphemeral |  11.994 μs |  0.0999 μs |  0.0885 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 1024        | ChaCha20Poly1305 | NativeEphemeral |  26.422 μs |  0.1918 μs |  0.1794 μs |  0.8850 |       - |       - |    2848 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **KeyFile**         | **248.504 μs** |  **0.6441 μs** |  **0.5710 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | KeyFile         | 268.541 μs |  2.1529 μs |  2.0138 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | KeyFile         | 761.932 μs |  6.5398 μs |  6.1173 μs | 54.6875 | 54.6875 | 54.6875 |  306061 B |
| **Encrypt**                | **65536**       | **Aes256Gcm**        | **NativeEphemeral** | **249.352 μs** |  **1.5352 μs** |  **1.4360 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 65536       | Aes256Gcm        | NativeEphemeral | 268.593 μs |  1.6545 μs |  1.4666 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 65536       | Aes256Gcm        | NativeEphemeral | 763.458 μs |  5.3776 μs |  5.0303 μs | 54.6875 | 54.6875 | 54.6875 |  306060 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **KeyFile**         | **309.622 μs** |  **2.4090 μs** |  **2.2534 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | KeyFile         | 342.143 μs |  6.4241 μs |  6.3093 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | KeyFile         | 874.114 μs | 16.6529 μs | 17.8184 μs | 54.6875 | 54.6875 | 54.6875 |  306060 B |
| **Encrypt**                | **65536**       | **ChaCha20Poly1305** | **NativeEphemeral** | **321.153 μs** |  **5.9391 μs** |  **6.0990 μs** |       **-** |       **-** |       **-** |         **-** |
| Decrypt                | 65536       | ChaCha20Poly1305 | NativeEphemeral | 331.689 μs |  3.3120 μs |  2.7657 μs |       - |       - |       - |         - |
| DataProtectorRoundTrip | 65536       | ChaCha20Poly1305 | NativeEphemeral | 849.855 μs |  8.0706 μs |  6.7393 μs | 54.6875 | 54.6875 | 54.6875 |  306060 B |
