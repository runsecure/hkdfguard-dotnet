```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz, 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method          | Threads | Algorithm        | Storage         | Mean     | Error     | StdDev    | Allocated |
|---------------- |-------- |----------------- |---------------- |---------:|----------:|----------:|----------:|
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **KeyFile**         | **5.270 μs** | **0.0561 μs** | **0.0469 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | KeyFile         | 4.546 μs | 0.0319 μs | 0.0283 μs |         - |
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **NativeEphemeral** | **4.821 μs** | **0.0630 μs** | **0.0559 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | NativeEphemeral | 4.147 μs | 0.0413 μs | 0.0366 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **KeyFile**         | **7.269 μs** | **0.0488 μs** | **0.0381 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | KeyFile         | 6.716 μs | 0.0867 μs | 0.0769 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **NativeEphemeral** | **7.018 μs** | **0.1030 μs** | **0.0860 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | NativeEphemeral | 6.371 μs | 0.1140 μs | 0.1841 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **KeyFile**         | **3.015 μs** | **0.0511 μs** | **0.0427 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | KeyFile         | 2.568 μs | 0.0454 μs | 0.0666 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **NativeEphemeral** | **2.893 μs** | **0.0566 μs** | **0.0556 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | NativeEphemeral | 2.441 μs | 0.0488 μs | 0.0892 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **KeyFile**         | **4.079 μs** | **0.0688 μs** | **0.0610 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | KeyFile         | 3.633 μs | 0.0707 μs | 0.0814 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **NativeEphemeral** | **3.875 μs** | **0.0754 μs** | **0.0981 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | NativeEphemeral | 3.432 μs | 0.0663 μs | 0.0680 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **KeyFile**         | **2.281 μs** | **0.0284 μs** | **0.0252 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | KeyFile         | 2.005 μs | 0.0242 μs | 0.0226 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **NativeEphemeral** | **2.109 μs** | **0.0235 μs** | **0.0220 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | NativeEphemeral | 1.835 μs | 0.0097 μs | 0.0091 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **KeyFile**         | **2.893 μs** | **0.0294 μs** | **0.0275 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | KeyFile         | 2.585 μs | 0.0246 μs | 0.0230 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.739 μs** | **0.0352 μs** | **0.0329 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | NativeEphemeral | 2.382 μs | 0.0268 μs | 0.0238 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **KeyFile**         | **1.833 μs** | **0.0187 μs** | **0.0165 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | KeyFile         | 1.602 μs | 0.0185 μs | 0.0154 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **NativeEphemeral** | **1.703 μs** | **0.0180 μs** | **0.0159 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | NativeEphemeral | 1.480 μs | 0.0240 μs | 0.0201 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **KeyFile**         | **2.299 μs** | **0.0268 μs** | **0.0238 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | KeyFile         | 2.055 μs | 0.0216 μs | 0.0191 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.170 μs** | **0.0314 μs** | **0.0278 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | NativeEphemeral | 1.952 μs | 0.0277 μs | 0.0259 μs |         - |
