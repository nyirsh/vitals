# The console's own ScePsp2Compat

Where things are in Sony's `ScePsp2Compat`, which the browser provider hooks ([browser.md](browser.md)): the
offsets in [browser_abi.h](../common/include/vitals/browser_abi.h) and
[module_descriptor.h](../vitals-browser/module_descriptor.h) come from here. Versions up to 2.6 hooked a newer
build that vitals shipped; its places are the *2.6* columns.

On a 3.65 Vita, pages load over TLS 1.2 and 1.3 and the prompt for an expired certificate works. It hasn't
been tried on a 3.60 console.

- **3.60 and 3.65 are the same for this.** Their decrypted modules differ in 6 bytes: the module ID
  (`0xB7A91A44` on 3.60, `0xC69549BB` on 3.65) and two version bytes. Every offset below holds for both.
- **It loads privately** (checked on 3.65): code at `0x81200170`, flags `0x00001000`. Hooks stay in the
  browser's process. How 3.60 loads it hasn't been checked.
- **Sizes:** code `0x39bbb8`/`0x39bce0`, data `0x9ef0`/`0xd4fc` (in the file / in memory).
- **libcurl** is 7.24.0, against 7.34.0 in 2.6's build.

## Functions

| Function      | 2.6       | Sony's    |
| ------------- | --------- | --------- |
| connect       | `0xa5ece` | `0xa3eb0` |
| close         | `0xa36ba` | `0xa13b8` |
| pending       | `0xa6240` | `0xa4258` |
| check         | `0xa354c` | `0xa123e` |
| timeleft      | `0x93f18` | `0x932ac` |
| socket_wait   | `0x97e82` | `0x973ca` |
| `d2i_X509`    | `0x48d64` | `0x48d58` |
| `X509_free`   | `0x48d84` | `0x48d78` |

connect takes the same arguments (connection, socket index, nonblocking, done) and returns the same
errors. On success it sets the state to 2, puts its own recv and send in the connection, sets done
to 1 and the connecting state to 0, as the provider does.

## Connection fields

| Field                      | 2.6     | Sony's    |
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

| Setting                 | Option | 2.6        | Sony's     | Read by the TLS code |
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

- **The two verify settings are 32-bit numbers.** Read as bytes, a value such as 256 would look like "off".
- **`SSL_VERIFYHOST` 1** is accepted by Sony's libcurl, which then only logs a wrong name. The provider
  takes anything but 0 as "check the name".

## Certificate errors for WebKit

The certificate check that fills in WebKit's request is the same code in both builds, at `0x9296`, and
so is the code around it (`0x8f00` to `0xb500`, call targets and addresses aside). The offsets in
[browser.md](browser.md) (+12, +16, +20) and the chain record's layout hold.

## Connections the provider declines

They go to the engine's own TLS, which is libcurl 7.24.0's with Sony's OpenSSL. `COOKIE` (752) and
`COOKIEJAR` (756), next to the client certificate's settings, change nothing in the TLS and don't count.
