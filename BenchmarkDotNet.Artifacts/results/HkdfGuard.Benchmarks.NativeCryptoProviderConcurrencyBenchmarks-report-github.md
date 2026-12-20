```

BenchmarkDotNet v0.15.8, Linux Zorin OS 18.2
Intel Core i5-10210U CPU 1.60GHz (Max: 0.40GHz), 1 CPU, 8 logical and 4 physical cores
.NET SDK 10.0.116
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method          | Threads | Algorithm        | Storage         | Mean     | Error     | StdDev    | Allocated |
|---------------- |-------- |----------------- |---------------- |---------:|----------:|----------:|----------:|
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **KeyFile**         | **5.190 μs** | **0.0118 μs** | **0.0098 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | KeyFile         | 4.431 μs | 0.0254 μs | 0.0212 μs |         - |
| **ParallelEncrypt** | **1**       | **Aes256Gcm**        | **NativeEphemeral** | **4.762 μs** | **0.0260 μs** | **0.0203 μs** |         **-** |
| ParallelDecrypt | 1       | Aes256Gcm        | NativeEphemeral | 4.061 μs | 0.0140 μs | 0.0131 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **KeyFile**         | **7.246 μs** | **0.0984 μs** | **0.1011 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | KeyFile         | 6.445 μs | 0.0339 μs | 0.0283 μs |         - |
| **ParallelEncrypt** | **1**       | **ChaCha20Poly1305** | **NativeEphemeral** | **6.756 μs** | **0.0288 μs** | **0.0269 μs** |         **-** |
| ParallelDecrypt | 1       | ChaCha20Poly1305 | NativeEphemeral | 5.953 μs | 0.0127 μs | 0.0112 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **KeyFile**         | **2.909 μs** | **0.0556 μs** | **0.0703 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | KeyFile         | 2.439 μs | 0.0477 μs | 0.0446 μs |         - |
| **ParallelEncrypt** | **2**       | **Aes256Gcm**        | **NativeEphemeral** | **2.689 μs** | **0.0295 μs** | **0.0246 μs** |         **-** |
| ParallelDecrypt | 2       | Aes256Gcm        | NativeEphemeral | 2.270 μs | 0.0333 μs | 0.0295 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **KeyFile**         | **3.928 μs** | **0.0543 μs** | **0.0454 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | KeyFile         | 3.474 μs | 0.0691 μs | 0.0679 μs |         - |
| **ParallelEncrypt** | **2**       | **ChaCha20Poly1305** | **NativeEphemeral** | **3.848 μs** | **0.0710 μs** | **0.0664 μs** |         **-** |
| ParallelDecrypt | 2       | ChaCha20Poly1305 | NativeEphemeral | 3.281 μs | 0.0653 μs | 0.0699 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **KeyFile**         | **2.229 μs** | **0.0248 μs** | **0.0232 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | KeyFile         | 1.916 μs | 0.0161 μs | 0.0151 μs |         - |
| **ParallelEncrypt** | **4**       | **Aes256Gcm**        | **NativeEphemeral** | **2.085 μs** | **0.0193 μs** | **0.0180 μs** |         **-** |
| ParallelDecrypt | 4       | Aes256Gcm        | NativeEphemeral | 1.796 μs | 0.0111 μs | 0.0104 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **KeyFile**         | **2.825 μs** | **0.0392 μs** | **0.0366 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | KeyFile         | 2.548 μs | 0.0254 μs | 0.0238 μs |         - |
| **ParallelEncrypt** | **4**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.646 μs** | **0.0364 μs** | **0.0341 μs** |         **-** |
| ParallelDecrypt | 4       | ChaCha20Poly1305 | NativeEphemeral | 2.361 μs | 0.0288 μs | 0.0269 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **KeyFile**         | **1.764 μs** | **0.0181 μs** | **0.0161 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | KeyFile         | 1.505 μs | 0.0173 μs | 0.0161 μs |         - |
| **ParallelEncrypt** | **8**       | **Aes256Gcm**        | **NativeEphemeral** | **1.618 μs** | **0.0119 μs** | **0.0111 μs** |       **1 B** |
| ParallelDecrypt | 8       | Aes256Gcm        | NativeEphemeral | 1.409 μs | 0.0131 μs | 0.0123 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **KeyFile**         | **2.190 μs** | **0.0289 μs** | **0.0241 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | KeyFile         | 1.915 μs | 0.0158 μs | 0.0140 μs |         - |
| **ParallelEncrypt** | **8**       | **ChaCha20Poly1305** | **NativeEphemeral** | **2.015 μs** | **0.0184 μs** | **0.0163 μs** |       **1 B** |
| ParallelDecrypt | 8       | ChaCha20Poly1305 | NativeEphemeral | 1.809 μs | 0.0112 μs | 0.0099 μs |         - |
