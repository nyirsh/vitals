# The console's own ScePsp2Compat

Where things are in Sony's `ScePsp2Compat`, which the browser provider hooks ([browser.md](browser.md)): the
offsets in [browser_abi.h](../common/include/vitals/browser_abi.h) and
[module_descriptor.h](../vitals-browser/module_descriptor.h) come from here.

vitals has been tested on 3.65, where pages load over TLS 1.2 and 1.3 and the prompt for an expired
certificate works, and on 3.60. The other firmwares haven't been tried on a console: their places come from the modules in Sony's update files,
decrypted with Vita3K (**Other > Decrypt All SELF**), whose 3.65 modules are byte for byte the ones a
console decrypts.

## The builds

Retail firmwares have four builds. Within one, only the module ID and two version bytes change.

| Build         | Code (file / memory)    | Data (file / memory) | libcurl |
| ------------- | ----------------------- | -------------------- | ------- |
| 3.60 to 3.65  | `0x39bbb8` / `0x39bce0` | `0x9ef0` / `0xd4fc`  | 7.24.0  |
| 3.67          | `0x39f4f8` / `0x39f620` | `0x9c28` / `0xd234`  | 7.34.0  |
| 3.68 to 3.73  | `0x39f508` / `0x39f630` | `0x9c28` / `0xd234`  | 7.34.0  |
| 3.74          | `0x39f678` / `0x39f7a0` | `0x9c34` / `0xd244`  | 7.34.0  |

| Firmware | Module ID    | Firmware | Module ID    | Firmware | Module ID    |
| -------- | ------------ | -------- | ------------ | -------- | ------------ |
| 3.60     | `0xB7A91A44` | 3.67     | `0xCA79380C` | 3.71     | `0x9D3D43AC` |
| 3.61     | `0x19D2F500` | 3.68     | `0x80CECE95` | 3.72     | `0x81FEC64E` |
| 3.63     | `0xC8CBF52F` | 3.69     | `0x23185978` | 3.73     | `0xF59F30F3` |
| 3.65     | `0xC69549BB` | 3.70     | `0xC0DC2AA2` | 3.74     | `0x37567865` |

- **3.68 to 3.73's** is the build vitals 2.0 to 2.6 shipped and hooked on 3.65.
- **3.74's libcurl** is the same code at other addresses. 3.67's differs in one place, outside its TLS.
- **It loads privately** (checked on 3.65): code at `0x81200170`, flags `0x00001000`. Hooks stay in the
  browser's process. How the others load it hasn't been checked.
- **Testkits and devkits** weren't looked at.

SceWebKit and SceKernelModulemgr, which vitals also has to know, are in
[firmware_profiles.h](../common/include/vitals/firmware_profiles.h).

## Functions

| Function      | 3.60 to 3.65 | 3.67      | 3.68 to 3.73 | 3.74      |
| ------------- | ------------ | --------- | ------------ | --------- |
| connect       | `0xa3eb0`    | `0xa5eba` | `0xa5ece`    | `0xa62da` |
| close         | `0xa13b8`    | `0xa36a6` | `0xa36ba`    | `0xa3ac6` |
| pending       | `0xa4258`    | `0xa622c` | `0xa6240`    | `0xa664c` |
| check         | `0xa123e`    | `0xa3538` | `0xa354c`    | `0xa3958` |
| timeleft      | `0x932ac`    | `0x93f18` | `0x93f18`    | `0x94324` |
| socket_wait   | `0x973ca`    | `0x97e6e` | `0x97e82`    | `0x9828e` |
| `d2i_X509`    | `0x48d58`    | `0x48d64` | `0x48d64`    | `0x49170` |
| `X509_free`   | `0x48d78`    | `0x48d84` | `0x48d84`    | `0x49190` |

connect takes the same arguments (connection, socket index, nonblocking, done) and returns the same
errors. On success it sets the state to 2, puts its own recv and send in the connection, sets done
to 1 and the connecting state to 0, as the provider does.

## Connection fields

| Field                      | 3.67 on | To 3.65   |
| -------------------------- | ------- | --------- |
| easy handle                | 0       | 0         |
| host name (SNI, matching)  | 136     | 128       |
| socket (+4 per index)      | 320     | 304       |
| recv (+4 per index)        | 340     | 316       |
| send (+4 per index)        | 348     | 324       |
| SSL part (+24 per index)   | 356     | 332       |

Inside the SSL part nothing moved: state +4, context +8, handle +12, certificate +16, connecting +20.

## Settings (easy handle)

Each was found where `curl_easy_setopt` writes it, by its public option number; those marked were also
followed to where the TLS code reads it.

| Setting                 | Option | 3.67 on    | To 3.65    | Read by the TLS code |
| ----------------------- | ------ | ---------- | ---------- | -------------------- |
| `SSLVERSION`            | 32     | 636        | 556        | yes                  |
| verify result           |        | 640        | 560        | yes                  |
| `SSL_VERIFYPEER`        | 64     | 644, byte  | 564, **32-bit** | yes             |
| `SSL_VERIFYHOST`        | 81     | 645, byte  | 568, **32-bit** | yes             |
| `SSL_CTX_FUNCTION`      | 20108  | 680        | 604        | yes                  |
| `SSL_CTX_DATA`          | 10109  | 684        | 608        | yes                  |
| `CERTINFO`              | 172    | 689, byte  | 613, byte  | yes                  |
| `SSLCERT`               | 10025  | 816        | 744        | yes                  |
| `SSLCERTTYPE`           | 10086  | 820        | 748        | yes                  |
| `SSLKEY`                | 10087  | 856        | 784        | yes                  |
| `KEYPASSWD`             | 10026  | 860        | 788        | no                   |
| `SSLKEYTYPE`            | 10088  | 864        | 792        | yes                  |
| `CAPATH`                | 10097  | 896        | 824        | yes                  |
| `CAINFO`                | 10065  | 900        | 828        | yes                  |
| `SSL_CIPHER_LIST`       | 10083  | 904        | 832        | yes                  |
| `CRLFILE`               | 10169  | 920        | 848        | yes                  |
| `ISSUERCERT`            | 10170  | 924        | 852        | yes                  |

- **The two verify settings are 32-bit numbers up to 3.65.** Read as bytes, a value such as 256 would look
  like "off". From 3.67 they're bytes, with other settings right after them.
- **`SSL_VERIFYHOST` 1** is accepted by Sony's libcurl, which then only logs a wrong name. The provider
  takes anything but 0 as "check the name".

## Certificate errors for WebKit

The certificate check that fills in WebKit's request is the same code in every build, at `0x9296`, and
so is the code around it (`0x8f00` to `0xb500`, call targets and addresses aside). The offsets in
[browser.md](browser.md) (+12, +16, +20) and the chain record's layout hold.

## Connections the provider declines

They go to the engine's own TLS, which is libcurl's with Sony's OpenSSL. `COOKIE` and
`COOKIEJAR` (752 and 756, or 824 and 828 from 3.67), next to the client certificate's settings, change nothing in the TLS and don't count.
