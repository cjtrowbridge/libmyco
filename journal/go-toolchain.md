# Development compiler upgrade

2026-12-31 on Linux amd64. Both modules now suggest Go 1.26.12 and
retain the 1.24.0 language minimum. The installed Go 1.24.4 launcher
verified a cached 1.26.12 distribution. Both project directories reported
1.26.12. Bootstrap selected its bin directory and disabled further switching.
With an empty module cache and only 1.24.4 on PATH, the prerequisite check
failed before the pipeline. No global Go configuration or app files changed.

| Compiler | Empty control bytes | Consumer bytes | Difference |
| --- | ---: | ---: | ---: |
| Go 1.24.4 | 1,558,842 | 2,989,195 | 1,430,353 |
| Go 1.26.12 | 1,821,735 | 3,133,776 | 1,312,041 |

Both builds used CGO disabled, trimpath and buildvcs=false. The complete
consumer grew by 144,581 bytes. The difference from the control shrank
by 118,312 bytes. This comparison includes the synthetic consumer driver.

Bootstrap passed source checks, vet, tests, race detection and consumer
execution. Both artifact headers confirmed Go 1.26.12. The three missed
defensive returns remain unchanged at 229/232 covered statements. The
selected Go implementation accepts the checked AES key length and fills
the default random read without recoverable failure. A separate local-only
1.24.4 package test, consumer build and execution passed as well.
