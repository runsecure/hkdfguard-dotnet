```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz, 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method          | Threads | Algorithm        | Storage         | Mean     | Error     | StdDev    | Allocated |
|---------------- |-------- |----------------- |---------------- |---------:|----------:|----------:|----------:|
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **KeyFile**         | **5.400 μs** | **0.1038 μs** | **0.1154 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | KeyFile         | 4.609 μs | 0.0501 μs | 0.0418 μs |         - |
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **NativeEphemeral** | **5.046 μs** | **0.0928 μs** | **0.0823 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | NativeEphemeral | 4.194 μs | 0.0817 μs | 0.0874 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **KeyFile**         | **7.531 μs** | **0.1396 μs** | **0.1238 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | KeyFile         | 6.700 μs | 0.1323 μs | 0.1299 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **NativeEphemeral** | **7.075 μs** | **0.0663 μs** | **0.0554 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | NativeEphemeral | 6.259 μs | 0.0575 μs | 0.0510 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **KeyFile**         | **3.061 μs** | **0.0504 μs** | **0.0471 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | KeyFile         | 2.617 μs | 0.0495 μs | 0.0530 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **NativeEphemeral** | **2.870 μs** | **0.0436 μs** | **0.0364 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | NativeEphemeral | 2.393 μs | 0.0369 μs | 0.0308 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **KeyFile**         | **4.120 μs** | **0.0806 μs** | **0.0828 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | KeyFile         | 3.603 μs | 0.0677 μs | 0.0601 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **NativeEphemeral** | **3.907 μs** | **0.0551 μs** | **0.0460 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | NativeEphemeral | 3.493 μs | 0.0680 μs | 0.0636 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **KeyFile**         | **2.281 μs** | **0.0260 μs** | **0.0230 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | KeyFile         | 1.990 μs | 0.0290 μs | 0.0271 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **NativeEphemeral** | **2.154 μs** | **0.0262 μs** | **0.0232 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | NativeEphemeral | 1.805 μs | 0.0358 μs | 0.0280 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **KeyFile**         | **2.865 μs** | **0.0457 μs** | **0.0357 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | KeyFile         | 2.577 μs | 0.0338 μs | 0.0282 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.763 μs** | **0.0541 μs** | **0.0664 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | NativeEphemeral | 2.405 μs | 0.0288 μs | 0.0240 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **KeyFile**         | **1.839 μs** | **0.0256 μs** | **0.0239 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | KeyFile         | 1.607 μs | 0.0157 μs | 0.0140 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **NativeEphemeral** | **1.713 μs** | **0.0170 μs** | **0.0227 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | NativeEphemeral | 1.506 μs | 0.0233 μs | 0.0218 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **KeyFile**         | **2.322 μs** | **0.0410 μs** | **0.0364 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | KeyFile         | 2.114 μs | 0.0414 μs | 0.0367 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.211 μs** | **0.0371 μs** | **0.0347 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | NativeEphemeral | 1.976 μs | 0.0391 μs | 0.0608 μs |         - |
