# PSN store and account replies: record layouts

Reply format of `https://native.{env}.ac.playstation.net/native/{group}/{action}.action`, read from
`np_commerce2.prx`, `np_commerce2_store.prx` and `np_commerce2_regcam.prx` in firmware 6.61. The
requests are in [firmware-network-calls.md](firmware-network-calls.md#4-psn-accounts-and-commerce).

The layouts are read from the code. The firmware does not name the fields, so the
[names](#what-the-fields-mean) come from two other places: the PS3's `sceNpCommerce2` structures as
published by RPCS3, which hold the same fields at the same positions, and the PSP screens that show
each value. No server was contacted.

## Framing

| Offset | Size | Meaning |
|---|---|---|
| 0 | 1 | Not read by the parser |
| 1 | 1 | Status. 0 is success, anything else becomes error `0x80551000 \| status` |
| 2 | 2 | Not read by the parser |
| 4 | … | Records, one after another |

Every record is:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 2 | Tag, big-endian. Only the low 12 bits are used |
| 2 | 2 | Length of the data, big-endian |
| 4 | … | Data: fixed fields first, then nested records |

- Integers are big-endian, 32-bit unless stated.
- 64-bit times are milliseconds since 1970; 0 means none.
- Text fields have a fixed width.
- Tag `0x01` wraps a list: item tag (2 bytes), item count (2 bytes), then the items.
- Tag `0x02` wraps one page of a longer list: item tag (2 bytes), three 2-byte numbers, then the
  items. The numbers are the total, start and count *(inferred; their order is not determined)*.
- Replies over 256 KB are refused, except for some session types.
- An error reply can carry a list of `0x78` records, which the firmware reports as `0x80550f93`.

## Records by action

Which records the firmware looks for after each action. The match comes from the order of the
library's functions, where each request is followed by the functions that read its reply
*(inferred)*. Nested records that the same function reads are included. Actions not listed are only
checked for status.

| Action | Tags |
|---|---|
| `crSess` | `15` `16` `57` `78` |
| `getCat` | `04` `06` `07` `0b` `0c` `0d` `10` `17` `18` `1a` `1b` `21` `28` `2a` `77` `78` |
| `getProd` | `04` `07` `08` `0c` `0d` `10` `12` `17` `18` `1c` `1d` `22` `29` `38` `77` `78` `80` `95` `9c` |
| `addCart` | `04` `07` `08` `10` `12` `15` `17` `18` `2c` `2d` `2f` `38` `3d` `3e` `4a` `4b` `4c` `4d` `4e` `80` `8a` `9c` |
| `remCart` | `15` `2c` `2d` `2f` |
| `getCart` | `15` `2c` `2d` `2f` |
| `purPrev` | `15` `2c` `2d` `2f` `58` |
| `purch` | `03` `15` `2c` `2f` `58` |
| `getCC` | `30` |
| `getProv` | `37` `3b` |
| `getPay` | `39` |
| `getDrm` | `04` `05` `09` `0a` `10` `14` `2b` `4a` `56` `80` `8d` `9d` |
| `getBill` | `36` `4f` `50` `51` `52` `54` |
| `getAddr` | `36` `4f` `52` |
| `getWal` | `2c` |
| `topupCC` | `03` `15` `2d` `30` |
| `topEdy` | `34` |
| `vchrRedPrev` | `10` `17` `18` `23` `24` `25` `31` `32` `33` `3d` `3e` `4a` `4b` `7a` `7f` `80` `85` `8f` `90` `99` `9c` |
| `vchrRed` | `03` `31` `32` `33` |
| `getResAddr` | `36` `4f` `50` `51` `52` `54` |
| `srchProd` | `28` `5c` `9b` |
| `getBillInfo` | `30` `36` `37` `39` `4f` `50` `51` `52` `54` |
| `getCnslAct` | `74` |
| `getEpw` | `76` |
| `getProdList` | `04` `07` `0c` `0d` `10` `11` `17` `18` `1e` `1f` `21` `23` `24` `25` `26` `27` `28` `3e` `4a` `4d` `56` `77` `7f` `80` `85` `87` `89` `8a` `8b` `8c` `8d` `8f` `90` `91` |
| `recomProds` | `28` `94` |
| `getProdIds` | `38` |
| `getCountries` | `5b` |
| `bindAccount` | `5e` `93` `a4` |
| `startReg` | `5f` |
| `getSecQ` | `61` |
| `getName` | `67` |
| `getOptIn` | `68` |
| `getWalOpt` | `69` |
| `submitReg` | `5e` |
| `authenticate` | `16` `58` `5e` `5f` `64` `a4` |
| `getTranHist` | `6b` |
| `getTranDetail` | `4a` `4b` `6d` `6f` `70` `7c` `8e` `91` |
| `getSrvs` | `04` `05` `10` `71` |
| `getSrvDetail` | `72` `79` `80` |
| `getSubscr` | `07` `08` `73` `7b` `80` `82` |
| `verifyDob` | `61` |
| `verifySecAns` | `5e` `5f` |
| `getMasterBill` | `30` `36` `37` `39` `4f` `50` `51` `52` `54` |
| `getMasterResAddr` | `36` `4f` `50` `51` `52` `54` |
| `verifyBill` | `5e` |
| `setAccountLang` | `37` `3b` `5f` `61` `78` |

Shared readers, used for more than one action: `10` `16` `17` `18` `1e` `1f` `23` `24` `25` `26` `27` `3d` `3e` `4a` `4b` `57` `5e` `5f` `78` `80` `87` `89` `8b` `8c` `95` `96` `9c`.

## Record contents

"Minimum" is the smallest data size the firmware accepts. A field can lie beyond it: the firmware
reads those without checking. `u32` and `u64` are big-endian numbers; "N bytes" is text or raw data
the firmware passes on by address. Offsets start at the record's data.

| Tag | Minimum | Fields | Nested records |
|---|---|---|---|
| `0x03` | `0x8` | `0x0` u64 | – |
| `0x15` | `0x4` | `0x0` u32 | – |
| `0x16` | `0x2a` | `0x0` 4 bytes, `0x4` 4 bytes, `0x8` u16, `0xa` u32, `0xe` u32, `0x12` u32, `0x16` u32, `0x1a` u32, `0x1e` 12 bytes | `15` `7d` `7e` |
| `0x17` | `0x8` | `0x0` u32, `0x4` 4 bytes | `0e` `10` |
| `0x18` | `0xc` | `0x0` 17 bytes | `10` `17` |
| `0x1a` | `0x59` | `0x0` 57 bytes, `0x39` u64 | `04` `06` `0b` `10` |
| `0x1b` | `0x59` | `0x0` 57 bytes, `0x39` u64, `0x41` u32, `0x45` u32 | `04` `06` `0b` `10` |
| `0x1c` | `0x55` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32 | `08` `80` `95` |
| `0x1d` | `0x59` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `08` `12` `38` `80` `95` `9c` |
| `0x1e` | `0x61` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `08` `80` `95` |
| `0x1f` | `0x65` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `08` `12` `38` `3c` `3d` `3e` `80` `85` `95` |
| `0x21` | `0x51` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x49` u32 | `04` `07` `0c` `10` |
| `0x22` | `0x5d` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x49` u32 | `04` `07` `0c` `0d` `10` `18` `77` |
| `0x24` | – | – | `42` `43` |
| `0x25` | – | `0x0` u32 | `3f` `40` `41` |
| `0x26` | `0x65` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32 | `04` `07` `0c` `10` `11` `18` `44` |
| `0x27` | `0x89` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32 | `04` `07` `0c` `0d` `10` `11` `18` `23` `24` `25` `44` `45` `77` |
| `0x28` | `0x4` | `0x0` u32 | – |
| `0x29` | `0x4` | `0x0` u32 | – |
| `0x2c` | `0xc` | `0x0` u32, `0x4` u64 | – |
| `0x2d` | `0x4` | `0x0` u32 | – |
| `0x2f` | `0x10` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` 4 bytes | `2e` |
| `0x30` | `0x19` | `0x0` 21 bytes, `0x15` 4 bytes | `0f` `63` |
| `0x31` | `0x4` | – | – |
| `0x32` | `0x8` | `0x0` u32, `0x4` u32 | – |
| `0x33` | `0x4` | `0x0` 4 bytes | `7a` |
| `0x34` | `0x1d` | `0x0` u32, `0x4` u32, `0x8` 17 bytes, `0x19` 4 bytes | `13` |
| `0x37` | `0x49` | `0x0` 65 bytes, `0x41` 8 bytes | `36` `3b` |
| `0x39` | `0x19` | `0x0` 17 bytes, `0x11` 8 bytes | `0f` `10` |
| `0x3b` | `0x45` | `0x0` 65 bytes, `0x41` 4 bytes | `3a` |
| `0x4a` | `0xc` | `0x0` u32, `0x4` u32, `0x8` u32 | – |
| `0x4b` | `0x8` | `0x0` u32, `0x4` u32 | `46` `47` `5a` |
| `0x4c` | `0x65` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | – |
| `0x4d` | `0x9d` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `04` `07` `08` `10` `12` `38` `3c` `3d` `3e` `44` `4b` `80` `85` |
| `0x4e` | `0x69` | `0x0` u32, `0x4` 101 bytes | – |
| `0x56` | `0x8` | `0x0` u32, `0x4` u32 | `07` `38` `44` `4b` `55` `59` `80` `91` `98` `9d` |
| `0x57` | `0x4` | `0x0` u32 | – |
| `0x58` | `0x8` | `0x0` u32, `0x4` u32 | – |
| `0x5b` | `0xf` | `0x0` 3 bytes, `0x3` u32, `0x7` u32, `0xb` 4 bytes | `5c` `9b` |
| `0x5e` | `0x32` | `0x0` u64, `0x8` 17 bytes, `0x19` 3 bytes, `0x1c` 6 bytes, `0x22` u32, `0x26` u32, `0x2a` u32, `0x2e` 4 bytes | `5d` |
| `0x5f` | `0x2c` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32, `0x10` u32, `0x14` u32, `0x18` u32, `0x1c` u32, `0x20` u32, `0x24` u32, `0x28` u32, `0x2c` u32, `0x30` u32, `0x34` u32, `0x38` u32 | – |
| `0x61` | `0x8` | `0x0` u32, `0x4` 4 bytes | `60` |
| `0x63` | `0x14` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32 | `62` |
| `0x64` | `0x18` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32, `0x10` u32, `0x14` 4 bytes | `58` `5d` |
| `0x67` | `0x4e` | `0x0` u32, `0x4` 33 bytes, `0x25` 33 bytes, `0x46` 8 bytes | `65` `66` |
| `0x68` | `0x8` | `0x0` u32, `0x4` u32 | – |
| `0x69` | `0x8` | `0x0` u32, `0x4` u32 | – |
| `0x6b` | `0x30` | `0x0` u64, `0x8` u64, `0x10` u64, `0x18` u32, `0x1c` u32, `0x20` u32, `0x24` u32, `0x28` 8 bytes | `5d` `6a` |
| `0x6d` | `0x5d` | `0x0` 57 bytes, `0x39` u64, `0x41` u64, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` 4 bytes | `04` `07` `08` `6c` |
| `0x6f` | `0x1c` | `0x0` u64, `0x8` u64, `0x10` u32, `0x14` u32, `0x18` 4 bytes | `6d` `6e` |
| `0x70` | `0x34` | `0x0` u64, `0x8` u64, `0x10` u64, `0x18` u32, `0x1c` u32, `0x20` u32, `0x24` u32, `0x28` 12 bytes | `5d` `6a` `6f` |
| `0x74` | `0xc` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32, `0x10` u32 | – |
| `0x78` | `0x8` | `0x0` u32, `0x4` u32 | – |
| `0x7a` | `0x5d` | `0x0` 57 bytes, `0x39` u64, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` 16 bytes | `04` `07` `08` `0c` `0d` `10` `77` `80` |
| `0x7b` | `0x49` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` 4 bytes | `08` |
| `0x7c` | `0xc` | `0x0` u32, `0x4` u32, `0x8` u32 | `44` |
| `0x7f` | `0x64` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32, `0x10` u32, `0x14` u32, `0x18` u32, `0x1c` u32, `0x20` u32, `0x24` u64, `0x2c` u64, `0x34` u64, `0x3c` u32, `0x40` u64, `0x48` 28 bytes | `11` `23` `24` `25` `3c` `3d` `3e` `44` `45` `85` `90` |
| `0x80` | – | `0x0` 49 bytes, `0x31` u32, `0x35` 57 bytes, `0x6e` 49 bytes, `0x9f` u32, `0xa3` u32, `0xa7` u32, `0xab` 57 bytes, `0xe4` u32, `0xe8` u64, `0xf0` u32 | `08` `84` |
| `0x83` | `0x14` | `0x0` u32, `0x4` u64, `0xc` u32, `0x10` u32 | – |
| `0x85` | – | `0x0` 49 bytes, `0x31` u32, `0x35` u32, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u64 | `11` `3c` `3d` `3e` |
| `0x87` | `0x61` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `08` `80` `95` |
| `0x89` | `0x65` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `08` `12` `38` `3c` `3d` `3e` `80` `85` `95` |
| `0x8a` | `0x9d` | `0x0` 57 bytes, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32, `0x4d` u32, `0x51` u32, `0x55` u32, `0x59` u32, `0x5d` u32, `0x61` u32, `0x65` u32 | `04` `07` `08` `10` `12` `38` `3c` `3d` `3e` `44` `4b` `80` `85` |
| `0x8b` | `0x65` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32 | `04` `07` `0c` `10` `11` `18` `44` |
| `0x8c` | `0x89` | `0x0` 49 bytes, `0x31` u32, `0x35` u64, `0x3d` u32, `0x41` u32, `0x45` u32, `0x49` u32 | `04` `07` `0c` `0d` `10` `11` `18` `23` `24` `25` `44` `45` `77` |
| `0x8d` | `0x8` | `0x0` u32, `0x4` u32 | `07` `38` `44` `4b` `55` `59` `80` `91` `98` `9d` |
| `0x8e` | `0xc` | `0x0` u32, `0x4` u32, `0x8` u32 | `44` |
| `0x8f` | `0x64` | `0x0` u32, `0x4` u32, `0x8` u32, `0xc` u32, `0x10` u32, `0x14` u32, `0x18` u32, `0x1c` u32, `0x20` u32, `0x24` u64, `0x2c` u64, `0x34` u64, `0x3c` u32, `0x40` u64, `0x48` 28 bytes | `11` `23` `24` `25` `3c` `3d` `3e` `44` `45` `85` `90` |
| `0x90` | – | `0x0` 49 bytes, `0x31` u32, `0x35` u32, `0x39` u32, `0x3d` u32, `0x41` u32, `0x45` u64 | `11` `3c` `3d` `3e` |
| `0x91` | `0x8` | `0x0` u32, `0x4` u32 | `92` |
| `0x93` | `0x4` | `0x0` u32 | – |
| `0x95` | – | `0x0` 49 bytes, `0x31` u32, `0x6e` 49 bytes, `0x9f` u32, `0xa3` u32, `0xa7` u32, `0xab` 57 bytes, `0xe4` u32, `0xe8` u64, `0xf0` u32, `0xf4` u32 | `83` `96` `97` |
| `0x96` | – | `0x0` 57 bytes | – |
| `0x98` | `0x8` | `0x0` u32, `0x4` u32, `0x8` u64 | – |
| `0x99` | `0x48` | `0x0` 28 bytes, `0x1c` u32, `0x20` u32 | `9c` |
| `0x9b` | `0x47` | `0x0` 6 bytes, `0x6` 65 bytes | – |
| `0x9c` | – | `0x0` 49 bytes, `0x31` u32, `0x35` u32, `0x39` u32, `0x3d` u64, `0x45` u64 | – |
| `0x9d` | – | `0x0` 49 bytes, `0x31` 49 bytes, `0x62` u32, `0x66` u32, `0x6a` u32 | `14` `59` `9f` |

## What the fields mean

"Screen" means the name comes from the PSP screen that shows the value. "PS3" means it comes from the
matching PS3 structure. Fields not listed have no known name.

### Store

| Tag | Record | Fields | Source |
|---|---|---|---|
| `0x16` | Session | `0x0` currency code, `0x4` currency symbol, `0x8` decimals, `0xa` smallest top-up, `0xe` largest top-up *(both inferred)*, `0x12` symbol position, `0x16` space around the symbol, `0x1a` flags. Nested: list of `0x15`, `0x7d` thousands separator, `0x7e` decimal mark | PS3, screen |
| `0x15` | Top-up amount on offer | `0x0` amount | Screen |
| `0x1a`, `0x1b` | Category: in a list, and the open one | `0x0` category id, `0x39` release date, `0x41` number of sub-categories, `0x45` number of products (`0x1b` only) | PS3 |
| `0x28` | Kind of content in a category entry | `0x0` type | PS3 |
| `0x21`, `0x22` | Product: in a list, and in detail | `0x0` product id, `0x31` number of SKUs, `0x35` release date | PS3 |
| `0x26`, `0x27`, `0x8b`, `0x8c` | Product, in other lists | `0x0` product id, `0x31` number of SKUs, `0x35` release date | Same layout as above |
| `0x18` | Age rating | `0x0` rating system id | PS3 |
| `0x17` | Rating descriptor | `0x0` type: 1 has an image, 2 a text | PS3 |
| `0x1c`, `0x1d` | SKU: in a list, and in detail | `0x0` SKU id, `0x39` type, `0x3d` uses left, `0x41` time left, `0x45` whether it can be bought, `0x49` annotation, `0x4d` can be downloaded, `0x55` price | PS3 |
| `0x1e`, `0x1f`, `0x4c`, `0x4d`, `0x87`, `0x89`, `0x8a` | SKU, elsewhere | As `0x1c` | Same layout |
| `0x23` | Genre | Text | Screen |
| `0x24` | Cast member | Name in `0x42`. `0x43` is a second text | Screen |
| `0x25` | Crew member or author | `0x0` role, name in `0x3f`. `0x40` and `0x41` are further texts | Screen |
| `0x3d`, `0x3e` | Audio language; subtitle or book language | `0x0` 3-byte code; `0x3d` can add a u32 at `0x3`, the sound format *(inferred)* | Screen |

### Cart, wallet and payment

| Tag | Record | Fields | Source |
|---|---|---|---|
| `0x03` | Transaction | `0x0` transaction id *(inferred)* | – |
| `0x2c` | Wallet | `0x0` balance, `0x4` time | Screen |
| `0x2d` | Top-up | `0x0` amount *(inferred)* | – |
| `0x2f` | Cart | `0x0`, `0x4`, `0x8` sub-total, tax and total *(inferred, order too)*, then the items in `0x2e` | Screen |
| `0x30` | Saved card | `0x0` card number as shown to the user, `0x0f` brand | Screen |
| `0x63` | Card details | Four numbers, probably start and expiry month and year *(inferred)*, then `0x62` card holder's name | Screen |
| `0x39` | Payment method on offer | `0x0` method id, `0x0f` name such as `Maestro`, `0x10` image | Screen |

### Account

| Tag | Record | Fields | Source |
|---|---|---|---|
| `0x5e` | Account | `0x0` account id, `0x8` online id *(inferred)*, `0x19` country, `0x1c` language, `0x22` account type *(inferred)*, `0x5d` sign-in name | Screen |
| `0x67` | Name | `0x0` gender, `0x4` and `0x25` first and last name *(order inferred)*, `0x65` and `0x66` the same in a second form | Screen |
| `0x37` | State or province | `0x0` name, `0x36` code, then its cities in `0x3b` | Screen |
| `0x3b` | City | `0x0` name, `0x3a` code | Screen |
| `0x5b` | Country | `0x0` code, `0x3` and `0x7` ages *(inferred)*, languages in `0x5c` | – |
| `0x9b` | Name of a country in one language | `0x0` language, `0x6` name | Screen |
| `0x61` | Security questions | A list of `0x60` | Action name |
| `0x68` | Mail choices | `0x0` from Sony, `0x4` from partners *(order inferred)* | Request field names |
| `0x69` | Wallet options | `0x0` automatic top-up, `0x4` ask for the password at checkout *(order inferred)* | Request field names |
| `0x74` | Console activation | `0x0` kind: 1 games, 2 video *(inferred)*, `0x8` this console is activated, `0xc` consoles used, `0x10` consoles allowed *(both inferred)* | Screen |
| `0x78` | Error detail | `0x0` area, `0x4` which field was refused *(inferred)* | Screen |

### Tags that hold one text

| Tag | Content |
|---|---|
| `0x04` | Publisher |
| `0x06`, `0x0b` | Category name; description |
| `0x07`, `0x0c`, `0x0d` | Product name; short description; long description |
| `0x08` | SKU name |
| `0x0e` | Rating description |
| `0x10` | Image address |
| `0x12` | Content address, for SKU type 2 |
| `0x38` | Product id |
| `0x77` | Legal text |
| `0x4f`, `0x50`, `0x51` | Address lines 1 to 3 |
| `0x52`, `0x36`, `0x54` | City; state or province; postal code |
| `0x5d` | Sign-in name |

## Tags without fixed fields

These tags are looked up without reading fixed fields, so they hold one text or a nested list:
`0x04`, `0x05`, `0x06`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x0b`, `0x0c`, `0x0d`, `0x0e`, `0x0f`, `0x10`, `0x11`, `0x12`, `0x13`, `0x14`, `0x23`, `0x2a`, `0x2b`, `0x2e`, `0x36`, `0x38`, `0x3a`, `0x3c`, `0x3d`, `0x3e`, `0x3f`, `0x40`, `0x41`, `0x42`, `0x43`, `0x44`, `0x45`, `0x46`, `0x47`, `0x4f`, `0x50`, `0x51`, `0x52`, `0x54`, `0x55`, `0x59`, `0x5a`, `0x5c`, `0x5d`, `0x60`, `0x62`, `0x65`, `0x66`, `0x6a`, `0x6c`, `0x6e`, `0x71`, `0x72`, `0x73`, `0x76`, `0x77`, `0x79`, `0x7d`, `0x7e`, `0x82`, `0x84`, `0x92`, `0x94`, `0x97`, `0x9f`, `0xa4`.

In [Record contents](#record-contents), a row with a minimum but no fields means the firmware checks the size and passes
the data on.
