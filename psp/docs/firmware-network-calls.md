# Every network call in PSP firmware 6.61

What the PSP's own firmware contacts, what it sends and what it expects back. Read from the
decrypted 6.61 modules in `dumps/psp/6.61/flash0/` (PSP-1000/2000/3000/Street) and in the PSP Go's own
6.61 update, `dumps/psp/661go.PBP`. The two make the same calls except where [PSP Go](#psp-go) says
otherwise. TLS, cookies and
certificate checks are in [libhttp-https.md](libhttp-https.md),
[libhttp-browser.md](libhttp-browser.md), [libssl-internal.md](libssl-internal.md) and
[libssl-dnas-np.md](libssl-dnas-np.md); this document is about the calls themselves.

**This is static analysis.** Nothing was run on a PSP and no server was contacted, so it says what
the firmware is built to do, not which servers still answer.

How sure each statement is:

- No mark: read directly from the code or its tables.
- *(inferred)*: follows from names or context, not from a traced code path.
- *(not determined)*: looked for and not settled.

Placeholders:

| Placeholder | Meaning |
|---|---|
| `{env}` | PSN environment, registry `/CONFIG/NP/env`. Retail is normally `np` (general knowledge, not in the dump) |
| `{commid}` | A game's NP communication id |
| `{TITLEID}` | A game's title id |
| `{ticket}` | The binary PSN ticket from [sign-in](#2-psn-sign-in) |

## Contents

- [Overview](#overview)
- [1. Updates](#1-updates)
- [2. PSN sign-in](#2-psn-sign-in)
- [3. PSN community: profiles, friends, rankings, storage](#3-psn-community)
- [4. PSN accounts and commerce](#4-psn-accounts-and-commerce)
- [5. PlayStation Store pages and tracking](#5-playstation-store-pages-and-tracking)
- [6. Downloads, activation and DRM](#6-downloads-activation-and-drm)
- [7. DNAS](#7-dnas)
- [8. Internet browser and web filter](#8-internet-browser-and-web-filter)
- [9. Connection test and hotspots](#9-connection-test-and-hotspots)
- [10. XMB content: Information Board, RSS, radio, UMD, links](#10-xmb-content)
- [11. Remote Play, LocationFree, 1seg, Skype](#11-remote-play-locationfree-1seg-skype)
- [12. Local network, UPnP and STUN](#12-local-network-upnp-and-stun)
- [13. Addresses that are not calls](#13-addresses-that-are-not-calls)
- [14. Limits](#14-limits)

## Overview

| Host | Scheme | Used for | Module | Personal data sent |
|---|---|---|---|---|
| `{region}.psp.update.playstation.org` | http | Firmware update list | `libupdown` | none |
| `fj00.psp.update.playstation.org` | http | Connection test, UMD Video link | `netconf_plugin`, `video_plugin` | UMD Video: disc link data |
| `a0.ww.{env}.dl.playstation.net` | https | Game updates, title storage | `libgameupdate`, `np_service` | title id |
| `auth.{env}.ac.playstation.net` | https | PSN sign-in | `np_auth` | **login, password, console id** |
| `native.{env}.ac.playstation.net` | https | Accounts, store, wallet, checkout | `np_commerce2*` | **account, address, card data** |
| `commerce.{env}.ac.playstation.net` | https | Activation, licences | `npinstaller_plugin` | **login, password, console id** |
| `account.{env}.ac.playstation.net` | https | DRM download start and finish | `npinstaller_plugin` | **login, password, console id** |
| `mds.{env}.ac.playstation.net` | https | Marlin video DRM | `marlindownloader`, `mlnapp_proxy` | **login, password, console id** |
| `*.{env}.community.playstation.net` | http/https | Profiles, rankings, storage | `np_service` | ticket, online id |
| `imgw.{country}.{env}.communication.playstation.net` | https | Friends and block list | `np_service` | ticket, online id, message |
| `go-camp-go.ww.{env}.community.playstation.net` | https | Campaigns, UMD vouchers | `np_campaign` | ticket, console/disc proof |
| `static-resource.{env}.community.playstation.net` | http | Per-game server lists | `np_service`, `np_matching2` | none |
| `nsx.sec.{env}.dl.playstation.net` | https | Store pages | `store_browser_plugin`, `npsignup_plugin` | none in the URL |
| `nsx-e.{env}…`, `nsx-e.sec.{env}…` | http/https | Store usage tracking | store, checkout, sign-up, account | session id, viewed items |
| `{env}.dl.playstation.net` | http | Store content availability | store, checkout | none |
| `legaldoc.dl.playstation.net` | http | Terms of service | sign-up, checkout | none |
| `{pscode}.pspgate1.dnas.playstation.org` | https | DNAS check | `libdnas_core` | encrypted console/game id |
| `infoboard.ww.dl.playstation.net` | http | Information Board | `recommend_browser` | none |
| `psp01.url.trendmicro.com`, `boxreg.trendmicro.com` | http | Web filter | `htmlviewer_*` | **console id, every URL visited** |
| `crl.marlin-tmo.com` | http | Marlin revocation list | `mlncmn`, `mlnbb` | none |
| `{two letters}.{env}.stun.playstation.net` | UDP 3478 | NAT type | `pspnet_upnp`, `np_matching2` | none |
| Matching servers named by `-matching.xml` | TLS 443, TCP 3478 | Online game rooms | `np_matching2` | ticket, online id, console id |
| `www.playstation.com`, `welcome.hotspot.t-mobile.com` | http | Hotspot detection | `pspnet_wispr` | hotspot login |

### PSP Go

The Go's update unpacks to 341 files. 310 of them, including every module listed above except
`netconf_plugin`, are byte for byte the same as in the other models' update. The remaining 31 are hardware
drivers, Bluetooth and screen modules, and their resources. No address appears only on the Go.

| Difference | Where |
|---|---|
| Update list comes from the `list2` address | [Update list](#firmware-update-list-libupdownprx) |
| Network setup is `netconf_bt_plugin` instead of `netconf_plugin`. The connection test is the same | [Connection test](#connection-test-netconf_pluginprx) |
| Internet access through a Bluetooth phone | [Bluetooth modem](#bluetooth-modem-psp-go) |
| Skype uses `skype_ve_05g`, its voice codec, instead of `skype_ve`. It holds no addresses | [Skype](#skype-skype_main_pluginprx-skype_skyhostprx) |

The UMD drivers are missing, so calls that need a disc (the UMD Video link and the `consume_umd` campaign
action) are in the shared modules but should never happen on a Go *(inferred)*.

### Common behaviour

HTTP goes through `libhttp.prx`, except DNAS, UPnP, LocationFree and Skype, which open their own
sockets. libhttp adds `Host`, `User-Agent`, `Connection`, `Accept*`, cookies and, for POST,
`Content-Length`. Several callers remove `Accept`, `Accept-Encoding` or `Accept-Charset`; this is
noted where it applies.

## 1. Updates

### Firmware update list (`libupdown.prx`)

Used by System Update, PSN sign-in and sign-up.

```
GET http://{host}.psp.update.playstation.org/update{path}psp-updatelist.txt
GET http://{host}.psp.update.playstation.org/update/psp/list2{path}psp-updatelist.txt
User-Agent: PSPUpdate-agent/1.0.0 libhttp/1.0.0
```

The second form is used when bit `0x40` of the target id is set. The id is the hardware model's base
plus the region case below:

| Model number in the console's product code | Target ids start at | Address |
|---|---|---|
| 1, 2 | `0x10` | First |
| 3 | `0x20` | First |
| 4, 6, 8 | `0x30` | First |
| 5, 7: PSP Go *(inferred)* | `0x40` | Second |
| Anything else | `0x50` | Second |

`Accept` and `Accept-Encoding` are removed. Timeouts: resolve 3 s, connect 30 s, send and receive 60 s.

| Region case | Host | Path | | Region case | Host | Path |
|---|---|---|---|---|---|---|
| 0, default | `fj01` | `/jp/` | | 8 | `fo01f` | `/of/` |
| 1 | `fu01` | `/us/` | | 9 | `fo01g` | `/og/` |
| 2 | `fe01` | `/eu/` | | 10 | `fo01h` | `/oh/` |
| 3 | `fo01a` | `/oa/` | | 11 | `fo01i` | `/oi/` |
| 4 | `fo01b` | `/ob/` | | 12 | `fo01j` | `/oj/` |
| 5 | `fo01c` | `/oc/` | | 13 | `fo01k` | `/ok/` |
| 6 | `fo01d` | `/od/` | | 14 | `fo01l` | `/ol/` |
| 7 | `fo01e` | `/oe/` | | 15 | `fo01m` | `/om/` |

**Sent:** nothing beyond the URL.

**Expected:** `200` with `Content-Length` and a body under 64 KiB (404 has its own error). Plain
text, `#` for comments. The PSP uses the line that starts with its own `Dest`; keys are
case-insensitive:

| Key | Meaning |
|---|---|
| `Dest` | Target id, hex |
| `ImageVersion` | Offered version, hex. Not newer than the installed one means "no update" |
| `URI` | Download address, up to 10 |
| `CDN` | Optional, once. Exact use *(not determined)* |
| `CompatibleVersion` or `CompatibleSystemSoftwareVersion` | Version range the update applies to |
| `Retry`, `Timeout`, `CDN_Timeout` | Retry count and timeouts in seconds |

### Firmware update file

For each address in the list, until one works:

1. `HEAD {address}`, expecting `200` with a length.
2. If that fails, `GET` with `Range: bytes=0-1`, expecting `206` and `Content-Range: …/{total}`.
3. `GET {address}`, expecting `200` and the update `EBOOT.PBP`.

### Game updates (`libgameupdate.prx`)

```
GET https://a0.ww.{env}.dl.playstation.net/tpl/{env}/{TITLEID}/{TITLEID}-ver.xml
User-Agent: PSPGameUpdate-agent/1.0.0 libhttp/1.0.0
```

`Accept`, `Accept-Encoding` and `Accept-Charset` are removed.

**Sent:** the title id, in the URL.

**Expected:** `200` and XML of at most 65,535 bytes; `403` and `404` mean "no update". Elements read:

| Element | Attributes or children |
|---|---|
| `titlepatch` | `titleid`, `status` (`alive`) |
| `tag` | `name` |
| `package` | `version`, `size`, `sha1sum`, `url`, `psp_system_ver` |
| `paramsfo` | `title`, `title_00`, … (localized names) |

The package at `url` is then fetched as in [PKG download](#pkg-download-npinstaller_pluginprx).

## 2. PSN sign-in

`np_auth.prx` with constants from `np_core.prx`. It produces the ticket most other PSN calls send.

```
POST https://auth.{env}.ac.playstation.net/nav/auth
User-Agent: Lediatio Lunto Ritna
X-I-5-Version: 2.1
X-Platform-Version: PSP {system version}
Accept-Language: ja, en, fr, es, de, it, nl, pt, ru, ko, zh, ch
Content-Type: application/x-www-form-urlencoded
```

`X-I-5-Version` is the ticket version the caller asked for; 2.1 is the default. Timeouts are 20 s.

**Sent** (URI-escaped form; optional fields only when the caller supplies them):

| Field | Content |
|---|---|
| `type`, `first` | Request type; `first=true` on a first sign-in |
| `loginid`, `password` | PSN account e-mail and password |
| `serviceid` | Service the ticket is for |
| `consoleid` | 16-byte PSID in hex, then 32 zero digits |
| `entitlementid`, `consumedcount` | Entitlement to check or consume |
| `cookie` | Opaque data from the caller, returned in the ticket *(inferred)* |

System service ids: `IV0001-NPXS01001_00` (community), `…NPXS01003_00` (Remote Play), and
`IP9100-NPIA0900…` to `IP9105-NPIA90009…` (store and account management).

**Expected:**

| Part | Value |
|---|---|
| `Content-Type` | `application/x-i-5-ticket` |
| `X-I-5-Version` | Ticket version |
| `X-I-5-Status` | `OK`, or `NG; reason={hex}`, which becomes error `0x80550400 \| reason` |
| Body | Binary ticket, 1 to 65,536 bytes |

## 3. PSN community

### Requests (`np_service.prx`)

`User-Agent: PS3Community-agent/1.0.0 libhttp/1.0.0`. `Accept`, `Accept-Encoding` and
`Accept-Charset` are removed. Timeouts: 30 s connect, 120 s send and receive. Hosts are
`{prefix}.{env}.community.playstation.net` unless noted.

| Method | Scheme | Host prefix | Path |
|---|---|---|---|
| POST | https | `getprof` | `/basic_view/sec/get_self_profile` |
| POST | http | `getprof.{region}` | `/basic_view/func/get_profile` |
| POST | http | `getprof` | `/basic_view/func/get_avatar_category` |
| POST | http | `getprof` | `/basic_view/func/get_avatar_list` |
| POST | https | `profile` | `/basic_update/sec/register_self_profile` |
| POST | https | `profile` | `/basic_update/sec/update_self_profile` |
| POST | https | `updptl` | `/basic_update/sec/update_ptl` |
| POST | https | `updptl` | `/basic_update/sec/update_ci` |
| GET | http | `static-resource` | `/np/resource/basic/{…}_searchjid.xml` |
| POST | http | from `_searchjid.xml` | `/basic_view/func/search_jid` |
| GET | http | `static-resource` | `/np/resource/psp-title/{commid}/lobby/{commid}-lobby.xml` |
| GET | http | `static-resource` | `/np/resource/psp-title/{commid}/ranking/{commid}-ranking.xml` |
| GET | http | `static-resource` | `/np/resource/psp-title/{commid}/matching/{commid}-matching.xml` |
| POST | https | from `-ranking.xml` | `/ranking_update/sec/record_score` |
| POST | https | from `-ranking.xml` | `/ranking_update/sec/record_data` |
| POST | http | from `-ranking.xml` | `/ranking_view/func/get_game_data` |
| POST | http | from `-ranking.xml` | `/ranking_view/func/get_player_rank` |
| POST | http | from `-ranking.xml` | `/ranking_view/func/get_ranking` |
| POST | http | from `-ranking.xml` | `/ranking_view/func/get_board_info` |
| POST | https | `uploader` | `/uploader/sec/upload_data` |
| POST | https | `uploader` | `/uploader/sec/download_data` |
| POST | https | `uploader` | `/uploader/sec/get_data_list` |
| POST | https | `uploader` | `/uploader/sec/get_quota` |
| POST | https | `uploader` | `/uploader/sec/delete_data` |

**In the table but never called by the firmware:** `lobby.xml`, `ranking.xml`, every `ranking_*`
path, `upload_data`, `get_quota`, `delete_data`, `update_ptl` and `update_ci`. Only games could use
them, through the library that ships inside each game *(inferred)*. The ranking bodies are therefore
taken from the PS3, see [rankings](#rankings).

Bodies are XML, UTF-8, and the root element carries `platform="psp"` and `sv`, the SDK version the
running software was built with.

| Call | Sent | Expected |
|---|---|---|
| Own profile | `ticket` (base64), `env`, `avatar size="s\|m\|l"` | `profile`: `jid`, `onlinename`, `country`, `language1`–`3`, `aboutme`, `avatarurl`, `ptlp` |
| Update own profile | The above plus `onlinename`, `language1`–`3`, `aboutme`, avatar id | `result` attribute |
| Someone's profile | `jid`, avatar size | `profile`, as above |
| Search by online id | `online-id` | `jid` |
| Avatar categories | `start`, `max`, `lang` | `categories` of `category` |
| Avatar list | `start`, `max`, category, size | `avatars` with `avatarurl` |
| Online storage | `ticket`, `ticketjid`, then a `reference`, or `start`, `list-max` and `application` (`game`, `sys`, `premo`) | List: `data-info` with `reference`, `application`, `size`, `date`, `keep`. Quota (not called): `jid`, `quota`, `size`, `date` |
| Search server list | nothing | `searchjid-fqdn` |
| Matching server list | nothing | Signed XML, see below |
| Rankings | See [rankings](#rankings) | Same |

Response roots carry a `result` attribute with the server's status.

#### Rankings

The PSP firmware has the addresses but not the code that builds these bodies. The PS3's `vsh.elf` (4.93) has
both, for the same paths, so the formats below are the PS3's. That PSP games send the same is
*(inferred)*; expect `platform="psp"` where the PS3 sends `platform="ps3"`.

The root element is `ranking` with `platform` and `sv`. Values are the text of child elements unless
noted. Every request except `get_board_info` can also carry `clanid` for a clan ranking.

| Call | Sent |
|---|---|
| `get_board_info` | `titleid`, `board` |
| `get_ranking` | `titleid`, `board`, `start`, `list-max`, `option` |
| `get_player_rank` | `titleid`, `board`, one or more `jid`, `option` |
| `get_game_data` | `titleid`, `board`, `jid` with attribute `pc` |
| `record_score` | `ticket` (base64), `ticketjid`, `psid` (console id), `titleid` with attribute `version`, `board`, `pc`, `score`, `name`, `message`, `info`, `temp-rank`, `anticheat` |
| `record_data` | `ticket`, `ticketjid`, `titleid`, `board`, `pc`, `score`, `size`, then a blank line and the raw data |

| Field | Content |
|---|---|
| `titleid` | The game's communication id |
| `board` | Ranking table number |
| `pc` | Character number, for games with several per player *(inferred)*. On `jid` in `get_player_rank` it is sent only when not zero |
| `score` | Signed 64-bit number |
| `name` | Online id |
| `message` | Comment, under 64 characters |
| `info` | Extra game data in base64, up to 189 bytes, sent only if there is any |
| `option` | Empty element. Attributes `message` and `info` are `true` or `false` and say whether to return those fields. Clan rankings add `description` |
| `temp-rank` | Empty element with `use="1"` to ask for a provisional rank, else `0` |
| `anticheat` | Base64 of a 120-byte signed block, or data supplied by the caller |

**Expected:** XML with root `ranking` and a `result` attribute, plus:

| Call | Reply |
|---|---|
| `get_board_info` | `rank-limit`, `update-option`, `sort-option`, `data-limit`, `size-limit` |
| `get_ranking`, `get_player_rank` | `list` with attribute `number` (entries), `update` (date), `total`, and one `record` per entry. Clan rankings add `clan-name` and `tag` |
| `get_game_data` | The XML, a blank line, then the raw data |
| `record_score` | `temp-rank` |
| `record_data` | Nothing more |

Each `record` has a `serial` attribute and `jid` (with `pc`), `rank`, `score`, `name`, `data` (1 if
game data is stored), `date`, and `message` and `info` if asked for. `get_ranking` adds `max-rank`,
and clan rankings add `description`.

The server list, `{commid}-ranking.xml`, has root `ranking` with `record-fqdn` for the two `record_*`
calls and `view-fqdn` for the rest.

#### Matching server list

`{commid}-matching.xml` is the only one of these replies whose signature the firmware checks:

- The first line is `<!--Sce-Np-Signature:`, a space, and 40 hex digits. It is removed, with its line
  ending, before the rest is read.
- The value must be the HMAC-SHA1 of everything after that line, padded with zeros to a multiple of
  64 bytes. The 20-byte key is in `np_service.prx` at `0x106dc`, each byte XORed with `0x7f`.
- The body can be at most 64 KB.

The library also accepts the signature in an `Sce-Np-Signature` header, with `Sce-Np-Info-Length`
splitting the reply in two, but no firmware call uses that form.

The root element has a `status` (`alive`, `maintenance`, `end` or `before`) and a `titleid`, which must
match the game. Anything but `alive` stops the connection with its own error. Inside are one or more
`agent-fqdn` elements, each holding a host name and carrying `id`, `status` and `port`. What happens next is
in [matching](#matching-np_matching2prx).

### Title storage

```
GET https://a0.ww.{env}.dl.playstation.net/tss/{env}/{commid}/{commid}-{slot}.tss
```

Sends nothing else. The body is raw data for the game; `404` counts as an empty slot.

### Friends and block list

```
POST https://imgw.{country}.{env}.communication.playstation.net/imgw/sec/psp/{action}
User-Agent: PSP NP/1.0
```

`{country}` is two letters from the account. Actions:

- `friend/`: `get_friend_list`, `add_friend`, `remove_friend`, `deny_friend`, `accept_friend`,
  `get_friend_message_list`
- `block/`: `get_block_list`, `add_block_list`, `remove_block_list`

The body is binary: records of big-endian 16-bit tag, 16-bit length, then data.

| Tag | Content |
|---|---|
| `0x1000` | Envelope around everything else |
| `0x9001` | Two bytes, `0x0001` (version, *inferred*) |
| `0x9000` | One byte, `2` (platform, *inferred*) |
| `0x1002` | Ticket, after a zero 16-bit word and its own 16-bit length |
| `0x1003` | User id, 24 bytes: 16-byte online id, two 2-byte fields, 4 zero bytes |
| `0x1004` | Message text, for a friend request |
| `0x1006`, `0x1008` | First entry and number of entries, one byte each |

The reply uses the same format: `0x1006`, `0x1007` (total) and `0x1009` (the list).

### Campaigns (`np_campaign.prx`)

```
POST https://go-camp-go.ww.{env}.community.playstation.net/go_campaign/sec/{action}
User-Agent: campaign/1.0 (PSP (PlayStation Portable); 6.00)
```

Actions: `register_console`, `get_sku_id_list`, `consume_umd`, `get_own_voucher`, `check_console`.

**Sent:** `<campaign platform="psp" sv="{version}">` with:

| Action | `ticket` | `env` | `m1` | `skuid` |
|---|---|---|---|---|
| `register_console` | yes | yes | yes | |
| `get_sku_id_list` | yes | yes | | |
| `consume_umd` | yes | yes | yes, disc required | |
| `get_own_voucher` | yes | yes | | if given |
| `check_console` | | | yes | |

`ticket` is the ticket in base64. `m1` is a 256-byte block from a kernel driver, also base64, which
proves the console or, for `consume_umd`, the disc *(inferred)*. `sv` is the SDK version of the
running software.

**Expected:** `200` and XML with `campaign`, `result` (`true`), `registered`, `slots`, and a `list`
of `voucher` with `skuid` and `number`.

## 4. PSN accounts and commerce

`np_commerce2.prx`, `np_commerce2_store.prx` and `np_commerce2_regcam.prx`, behind the Store,
checkout, sign-up and account management.

```
POST https://native.{env}.ac.playstation.net/native/{group}/{action}.action
User-Agent: commerce2/1.0 (PSP (PlayStation Portable); 4.00)
Authorization: Basic cjI0NjpHUG9FZmJkYQ==
X-MediaInformation: PSP/480x272
Content-Type: application/x-www-form-urlencoded
Accept-Language: ja, en, …
Cookie: {session, once there is one}
```

The `Authorization` value is a constant in the firmware, the same on every console. Groups are
`store`, `reg`, `cam`, `upgrade` and `pwd`. A connection idle for more than 10 s is dropped and
reopened.

**Expected:** `200` (`500` and `503` have their own errors), the header
`X-NativeBuildVersion: XX.XX.XX.XX`, and a binary body: a 4-byte header whose second byte is the
status, then tagged records. The format, the field names and the records read after each action are in
[firmware-commerce-replies.md](firmware-commerce-replies.md).

### Actions

| Area | Actions |
|---|---|
| Session | `crSess`, `crSessTicket`, `crGuestSess`, `delSess`, `authenticate`, `authMaster` |
| Catalogue | `getCat`, `getProd`, `getProdList`, `getProdIds`, `getSkuList`, `srchProd`, `recomProds`, `getReward`, `getPivotForProd`, `getProdForPivot`, `getDrm` |
| Cart and purchase | `addCart`, `remCart`, `clearCart`, `getCart`, `purPrev`, `purch` |
| Wallet and payment | `getWal`, `getWalOpt`, `setWalOpt`, `getCC`, `regCC`, `topupCC`, `topEdy`, `topEdyRes`, `vchrRedPrev`, `vchrRed`, `getPay`, `remPay`, `getProv`, `getBill`, `getBillInfo`, `verifyBill`, `getMasterBill`, `verifyMasterBill` |
| Registration | `startReg`, `submitReg`, `submitUpgrade`, `bindAccount`, `getCountries`, `acptEula`, `verifyDob`, `sendConsentMail` |
| Account | `getAddr`, `getResAddr`, `setResAddr`, `getMasterResAddr`, `getName`, `setName`, `setLid`, `setCred`, `updPass`, `getEpw`, `verifyOid`, `setOid`, `setRrn`, `getOptIn`, `setOptIn`, `setAccountLang`, `getUsersFromCID` |
| Password recovery | `getSecQ`, `setSecQ`, `verifySecAns`, `sendPassResetMail`, `resetPass` |
| Sub-accounts | `setSubCtrl`, `resetSubPass` |
| History and services | `getTranHist`, `getTranDetail`, `getSrvs`, `getSrvDetail`, `getSubscr`, `getSubscrPlan`, `changeSubscr`, `cancelSubscr` |
| Devices | `regDevice`, `deregDevice`, `getCnslAct`, `getActCode` |
| Logging | `eventLog` |

### Parameters

The parameter sets below are each built by one function. The match to an action is by meaning
*(inferred)*, not by tracing each action code.

| Purpose | Fields sent |
|---|---|
| Session | `version`, `username`, `password`, `consoleId` |
| Guest session | `version`, `country`, `language`, `yob`, `mob`, `dob`, `consoleId` |
| Category | `storeType`, `categoryId`, `rewardId`, `startPosition`, `maxCountOfResults` |
| Product | `storeType`, `productId`, `categoryId`, `rewardId` |
| Search | `storeType`, `queryKey`, `queryValue`, `startPosition`, `maxCountOfResults` |
| Recommendations | `storeType`, `productIds`, `recommendationType`, `startPosition`, `maxCountOfResults` |
| Cart | `skuId` |
| Purchase | `password`, `quickPurchase`, `autoDepositFlag` |
| Entitlements | `skuIds`, `serviceId`, `rewardIds`, `drmContentType`, `startPosition`, `maxCountOfResults` |
| **Credit card** | `creditCard.` with `paymentMethodId`, `holderName`, `cardNumber`, `securityCode`, `issueNumber`, `startYear`, `startMonth`, `expireYear`, `expireMonth`, `address1`–`3`, `city`, `province`, `postalCode`, `save` |
| Edy top-up | `edyReceiptId`, `resultOfTopupFromEdy` |
| Voucher | `voucherCode` in three parts, `autoDepositFlag` |
| Event log | `storeType`, `eventType`, `id`, `url` |
| New login | `loginName`, `password`, `securityQuestion`, `securityAnswer` |
| Online id | `psHandle` |
| Name | `firstName`, `lastName`, `firstNameASCII`, `lastNameASCII`, `gender` |
| Korean resident number | `koreanId` |
| Mailing consent | `scexOptinFlag`, `affiliatesOptinFlag` |
| Sub-account limits | `subLoginName`, `contentRating`, `chatControl`, `searchControl`, `spendingLimitFlag`, `spendingLimit` |
| Wallet options | `autoDepositFlag`, `commercePasswordFlag` |
| Transactions | `loginName`, `fromYear`/`Month`/`Day`, `toYear`/`Month`/`Day`, `timezone`; or `transactionId` |
| Password reset | `version`, `loginName`, `yob`, `mob`, `dob`, `consoleId`; then `securityQuestion`, `securityAnswer` |

## 5. PlayStation Store pages and tracking

User agents: `PSPHTTP/0.1 STORE/0.1` (store), `PSPHTTP/0.1 CHECKOUT/0.1` (checkout),
`PSPHTTP/0.1 REG/0.1` (sign-up), `PSPHTTP/0.1 CAM/0.1` (account management).

| Method and URL | Purpose | Expected |
|---|---|---|
| GET `https://nsx.sec.{env}.dl.playstation.net/nsx/sec/Xz78TMQ1Uf31VCYr/{c or p}/{id up to its first '-'}/{id}.xml` | Store page | XML page; `Last-Modified` is read |
| GET `…/Xz78TMQ1Uf31VCYr/c/NSXVID/NSXVID-PN.PC.{%04X}-REGTOP.xml` | Sign-up front page | XML page |
| GET `http://{env}.dl.playstation.net/cdn/{…}/{…}/g` | Is this content available | Any 2xx |
| GET `http://legaldoc.dl.playstation.net/ps3-eula/psn/{…}_{…}_{…}.html` | Terms of service | HTML, shown to the user |

### Tracking requests

The Store and its companions report what the user looks at. Only the status code is read back.

```
GET https://nsx-e.sec.{env}.dl.playstation.net/nsx/sec/EPLVI04b?sid=&t=&c=&l=
GET http://nsx-e.{env}.dl.playstation.net/nsx/psp?sid=&t=&c=&l=
GET http://nsx-e.{env}.dl.playstation.net/nsx/psp?e=&t=&c=&l=&sid=
```

| Parameter | Content |
|---|---|
| `sid` | Session id |
| `e`, `t` | Event and type numbers *(inferred)* |
| `c`, `l` | Country and language *(inferred)* |
| `skuid`, `prdid`, `catid`, `cntid`, `mtrid` | Item being viewed or bought |
| `acatid`, `avtid` | Avatar category and avatar, in sign-up |

The plain `http` forms carry the session id unencrypted.

## 6. Downloads, activation and DRM

### PKG download (`npinstaller_plugin.prx`)

`User-Agent: PSPHTTP/1.0 libhttp/1.0`

1. `HEAD {content url}`, expecting `200`, `Content-Length` and `Content-Type`.
2. `GET {content url}?product={4 characters}&country={2 letters}`, saved as
   `PSP/GAME/DLTMP/DL.nnn.PKG`. `product` is four hex characters of the console id.
3. `GET` for the item's icon.

### Activation and licences

```
POST https://commerce.{env}.ac.playstation.net/{file}
User-Agent: If music be the food of love, play on; Give me excess of it
X-I-5-DRM-Version: 1.0
Content-Type: application/x-www-form-urlencoded
```

| File | Purpose | Returned body |
|---|---|---|
| `cap.m` | Activate the console | `act.dat` |
| `cdp.m` | Deactivate the console | status only *(inferred)* |
| `kdp.m` | Get a content licence | `.rif` |

**Sent:** `loginid`, `password` or `epassword`, `consoleid` (built by the console's install driver),
`productid`, `platform=PSP`, and `acttype` when needed (`4` on the second pass).

**Expected:** `200` with

- `X-I-5-DRM-Version: 1.0`
- `X-I-5-DRM-Status: OK`, or `NG; reason={hex}, max_console=…, current_console=…`
- `Content-Type: application/x-i-5-drm`

### DRM download start and finish

`POST https://account.{env}.ac.playstation.net/ecomm/ingame/startDownloadDRM`, and
`finishDownloadDRM` at the end. Same user agent, with `X-I-5-DL-Version: 1.0`.

**Sent:** `loginid`, `password` or `epassword`, `consoleid`, `productid`, `platform`.
**Expected:** `X-I-5-DL-Version`, `X-I-5-DL-Status`, `Content-Type: application/x-i-5-drm`.

### Marlin video DRM (`marlindownloader.prx`, `mlnapp_proxy.prx`)

`POST https://mds.{env}.ac.playstation.net/ws/services/{service}`

| Service | User agent |
|---|---|
| `personalize` | `PSN/Personalization` |
| `registrationActionToken`, `licenseActionToken`, `deregistrationActionToken` | `PSN/ActionTokenAcquisition` |
| `subscriptionActionToken`, `unsubscriptionActionToken` (`mlnapp_proxy` only) | `PSN/ActionTokenAcquisition` |

**Sent**, credentials in headers and the rest as a form:

- `X-UC-LoginId`, and `X-UC-EPassword` or `X-UC-Password`
- `X-Mln-ATAcq-Version` (`1.0` or `1.1`) and `X-Mln-ATAcq-Platform`, or `X-Mln-Per-Version: 1.0` and
  `X-Mln-Per-Platform`
- Body: `consoleid` (also `c1` or `duid`), `contentid`, `entitlementid`, `linkonly`

**Expected:** `200` or `500`, with `X-Mln-ATAcq-Status` or `X-Mln-Per-Status` holding `OK` or `NG`,
a `reason` and console and user counts. The body is an action token (`text/mrln-actnt` or
`application/vnd.marlin.drm.actiontoken+xml`) or personalization data
(`application/x-mln-personalization`).

The Marlin libraries also contain the revocation list address
`http://crl.marlin-tmo.com/crl/mtmocrls.crl`, and exchange SOAP messages with the servers named in an
action token.

## 7. DNAS

`libdnas_core.prx` writes its own HTTP over TLS, with Sony's DNAS root certificates.

```
POST /dnas-scei/psp-connect_{pscode, 4 hex digits} HTTP/1.0
Host: {pscode, 4 hex digits}.pspgate1.dnas.playstation.org
User-Agent: open sesame asdfjkl
Content-Type: image/gif
Content-Length: …
Cookie: {from the previous reply, if any}
```

The content type is a disguise: both bodies are encrypted binary.

**Expected:** `HTTP/1.x 200` with `Content-Length` of 1 to 2,047 and optionally `Set-Cookie`, or a
`302` with an `https://` `Location` (one redirect allowed). It tries to connect 5 times.

Development mode uses `pspdnas-ld02.rd.scei.sony.co.jp/dnas-scei/psp-connect_debug` and the user
agent `abra cadabra jugemjugem`.

## 8. Internet browser and web filter

### Browser (`htmlviewer_*`, `netfront.prx`, `dd_helper.prx`)

Every page the user opens gets:

| Header | Value |
|---|---|
| `User-Agent` | `Mozilla/4.0 (PSP (PlayStation Portable); 2.00)` |
| `x-psp-browser` | `6.60 ({mode}; system={version})` |
| `x-psp-productcode` | Region code such as `J1`, or `TOOL` |
| `x-psp-application` | Set when an application opened the browser |

`x-psp-environment` also exists in the module; when it is sent is *(not determined)*. Normal
`Accept*`, `Referer`, `Cookie`, `Range` and `If-*` headers are used as well.

Built-in pages, all plain page loads:

| Address | Where |
|---|---|
| `http://www.scei.co.jp/psp_netstart/{language}.html` | Start page: `jp gb fr es de it nl pt ru kr ct cs` |
| `http://manuals.playstation.net/document/pspindex.html` | Online manual |
| `http://www.google.com/hws/search` | Search |
| `http://www.jp.playstation.com/R/pspmenu_b001`, `…/pspmenu_a001` | Japanese PSP pages |
| `http://www.p-tv.jp/psp/`, `www.ps-portable.net` | Japanese PSP sites |
| `asia.playstation.com/psp`, `eu.playstation.com`, `ps-portable.playstation.co.kr`, `psp.us.playstation.com` | Regional PSP sites |
| `https://boxreg.trendmicro.com/TMWS/PSP` | Trend Micro filter sign-up |
| `https://sec.ifilter.jp/service/start.php?pagetype=psp` | i-FILTER sign-up |

### Flash (`mm_flash.prx`)

The browser's Flash Player plug-in, version 6.0 r72. It runs when a page contains Flash content and
has no server of its own: every request goes to an address given by the page or the Flash file, and is
handed to the browser, which adds the browser's headers and cookies.

| Request | Sent | Expected |
|---|---|---|
| Load a file or data, `GET` | The address, with any variables in the query | Flash file, text or XML |
| Send variables, `POST` | `Content-Type: application/x-www-form-urlencoded` unless the Flash file sets another, `Content-Length`, the variables | Same |
| Flash remoting, `POST` | `Content-Type: application/x-amf`, `Content-Length`, a binary AMF body | AMF body. Failures are reported to the Flash file as `HTTP: Failed` or `HTTP: Status {n}` |

A Flash file can add its own headers, but not these: `Host`, `User-Agent`, `Referer`,
`Authorization`, `Connection`, `Content-Length`, `Content-Location`, `Content-Range`, `Range`,
`Location` and other transport headers.

**Sockets never connect.** The code for `rtmp://` streaming (ports 1935, 443 and 80 in turn) and XML
sockets is present, but the plug-in's connect functions only return failure, and it imports no network
library.

**Addresses inside it that are not contacted as far as could be seen:**

- `http://www.macromedia.com/support/flashplayer/sys/` is only a name for the folder of saved player
  settings.
- `https://www.macromedia.com/bin/flashdownload.cgi?product=…` belongs to the player's component
  download. The function that builds it is only reachable through a table, and no use was found.
- `https://lab1.macromedia.com/cgi-bin/flashdownload.cgi` sits next to it, unused.
- `http://www.macromedia.com/bin/flashhelp.cgi?panel=%1&lang=%2` and
  `http://www.macromedia.com/go/player_settings_` are links inside the player's settings panel, a
  small Flash file stored in the plug-in. They would open only from that panel.

### Trend Micro web filter

When the filter is on, **each `http` or `https` address the user opens is first sent to Trend Micro
over plain HTTP**.

```
GET http://psp01.url.trendmicro.com:80/P0/{length}/{hex block}
User-Agent: wrstest
```

One request type goes to `boxreg.trendmicro.com` instead, for the subscription check *(inferred)*.

**Sent**, encoded inside the hex block: the console's OpenPSID, a product tag ending in `PSP01`, and
the page address or its parts.

**Expected:** `200` with category codes, a phishing flag and a reputation score. The last 200 answers
are cached by a SHA-1 of the address. A blocked page is replaced by one of:

- `http://webprotection.trendmicro.com/PSP/catblock.aspx?catid=&phm=&wrs=`
- `http://webprotection.trendmicro.com/PSP/catblock.aspx?errorid=`
- `http://boxreg.trendmicro.com/TMWS/BlockHandler?ec_result=`

### i-FILTER

No separate lookup: all browsing goes through the proxy `px.ifilter.jp:80`, which therefore sees it.

## 9. Connection test and hotspots

### Connection test (`netconf_plugin.prx`)

`netconf_bt_plugin.prx` on the PSP Go, with the same request.

```
GET http://fj00.psp.update.playstation.org/networktest/trial.txt
User-Agent: PSPNetconf-agent/1.0.0 libhttp/1.0.0
```

Cookies are off. Success is `200` with at least one body byte; the content is not checked.

`psn_plugin` and `skype_main_plugin` use the same user agent to `GET` a URL supplied by the access
point library (`sceNetApctl`) while connecting, with 5 s timeouts.

### Bluetooth modem (PSP Go)

The Go can go online through a paired phone. `btdun.prx` carries the data, `netconf_bt_plugin.prx` does the
setup and `pspnet_apctl.prx` dials. These are modem commands to the phone over Bluetooth, not calls to a
server. While dialling, each send and each reply can take up to 15 s.

**Setup**, when the user asks for the settings to be read from the phone:

| Sent | Expected | Used for |
|---|---|---|
| `AT+CGDCONT?` | `+CGDCONT:` lines: profile number, type and access point name. Up to 10 profiles of type `IP` | List shown to the user |
| `AT*EIAAUR=` | `*EIAAUR:` lines: profile number, user name and password | **Saved as the connection's user name and password** |

The chosen profile is saved with the phone number `*99***{profile}#`. `AT*EIAAUR` is an Ericsson command
(general knowledge), and an `ERROR` reply to it is accepted.

**Dialling:**

1. The initialisation command from the settings, if there is one, expecting `OK`.
2. `ATDT{phone number}`, expecting `CONNECT`. `NO CARRIER`, `ERROR`, `NO DIALTONE`, `BUSY` and
   `NO ANSWER` are failures.
3. The PPP connection, which signs in with the user name and password.

After that all calls in this document work as they do over Wi-Fi *(inferred)*.

### Hotspot login (`pspnet_wispr.prx`)

`User-Agent: WISPr/0.1 (PSP (PlayStation Portable); 3.00)`

1. `GET http://www.playstation.com/`, or `http://welcome.hotspot.t-mobile.com/` for T-Mobile. The
   PSP expects the hotspot to redirect this to its login page, with WISPr XML in the reply. A
   T-Mobile login page must be `https` on `.hotspot.t-mobile.com`.
2. `POST {login url}` as a form:
   `UserName=…&Password=…&button=Login&FNAME=0&OriginatingServer={probe url}`
3. `GET` for polling and logging out, at addresses from the reply.

For T-Mobile, `Password` is `0101/C/{value from the connection}/{MAC address in hex}/{password}`, so
it includes the PSP's MAC address.

## 10. XMB content

### Information Board (`recommend_browser.prx`)

1. `GET http://infoboard.ww.dl.playstation.net/download/infoboard/p/{file}`, one of:
   `j/country-select-j1.xml`, `a/…-uc2`, `a/…-mx2`, `e/…-au3`, `e/…-cek`, `e/…-cel`, `e/…-ru3`,
   `as/…-kr2`, `as/…-e12`, `as/…-tw1`, `as/…-hk5`.
2. The reply is `<select><countries><country news_url="…/rss.xml" skin_url="…/skin.xml">`. The
   firmware has built-in copies as a fallback.
3. `GET` for that `rss.xml` and `skin.xml`.

### RSS Channel (`file_parser_base.prx`, `rss_*`)

`GET {feed or media url}` with `User-Agent: PSPRssChannel-agent/1.0.0 libhttp/1.0.0`, plus `Referer`
and `Range` when set. Expects RSS, then audio, video or image files. The help link is
`http://www.playstation.com/manual/psp/rss/`.

### Internet Radio (`radioshack_plugin.prx`)

Opens `http://www.playstation.com/psp-app/radio.html`, whose scripts choose stations. Streams are
`GET` with `User-Agent: PSP-InternetRadio/1.0`, expecting `audio/mpeg` or `audio/aacp`.

### UMD Video link (`video_plugin.prx`)

```
GET http://fj00.psp.update.playstation.org/umdvideo/weblink.txt?url={url}?title={title}
User-Agent: UMDVideoforPSP-agent/1.0.0 libhttp/1.0.0
```

The second `?` is Sony's own (the format string is `%s?url=%s?title=%s`). Sent when the user follows
a web link from a UMD Video, which then opens in the browser. `url` is the link and `title` the
disc's name *(inferred)*; without a title only `url` is sent. The status is read and the body
ignored, so this only reports the click. Timeouts are 5 s.

### Links opened in the browser

| Address | From |
|---|---|
| `http://www.playstation.com/psp-app/sensme.html` | SensMe |
| `http://ps-devices.qriocity.com/psp/music_unlimited.html` | Music Unlimited |
| `http://playstationcomics.com/country-selector.html` | Comics |
| `http://book.dl.playstation.net/book/psp/NPJW00001/`, `…/NPEG00012/` | Reader downloads |
| `http://site.petamap.jp/psp/download/index.html` | PetaMap |
| `http://www.playstation.co.kr/psp/dmb/` | Korean DMB |

## 11. Remote Play, LocationFree, 1seg, Skype

### Remote Play (`premo_plugin.prx`)

HTTP to the user's own PS3, over the local network or the internet, default port 9293.
`User-Agent: premo/1.0.0 libhttp/1.0.0`.

| Path | Headers sent |
|---|---|
| `/sce/premo/session` | `PREMO-PSPID`, `PREMO-Version` (0.3), `PREMO-Mode`, `PREMO-Platform-Info` (PSP), `PREMO-Pad-Info`, `PREMO-UserName`, `PREMO-SIGNIN-ID`, `PREMO-Trans`, `PREMO-Video-Framerate`, `PREMO-VideoOut-Ctrl`, `PREMO-AVRCP` |
| `/sce/premo/session/ctrl` | `PREMO-Mode` (`session-term` or `change-bitrate`), bitrate limits |
| `/sce/premo/session/audio` | `PREMO-Audio-Codec`, `PREMO-Audio-Bitrate` |
| `/sce/premo/session/video` | `PREMO-Video-Codec`, `PREMO-Video-Resolution` |
| `/sce/premo/session/pad` | `PREMO-Pad-Index` |

After the first request, `SessionID` and `PREMO-Auth` are sent as well.

**Expected:** `SessionID`, `PREMO-Nonce`, `PREMO-PS3-Nickname`, `PREMO-Exec-Mode` (`VSH`, `GAME`,
`PS1`, `SUBDISPLAY`), `PREMO-Power-Control`, pad assignment, and the audio and video formats; then
the streams. On failure, `PREMO-Application-Reason`.

### LocationFree Player (`lftv_main_plugin.prx`, `lftv_middleware.prx`)

To the user's own base station:

| Call | Data |
|---|---|
| `http://{base}/psp/`, `http://{base}/vupstart.htm` | Setup and update pages |
| `/lfx/registration`, `User-Agent: Sony Location Free TV` | Sends version, alias, MAC address, serial number and model; gets a shared key and status |
| Streaming GET and POST, `User-Agent: LFXStreamingClient` | Digest authentication, then audio and video |
| Tunnel, `User-Agent: LFX HTTP Tunnel Client 1; model=LF-PSP…` | The stream wrapped in HTTP |
| RTSP `DESCRIBE`, `SETUP`, `PLAY`, `TEARDOWN`, `LFX_MSG` | Stream control |

`http://remote.locationfree.sony.net/psp/download.cgi` is opened in the browser for remote control
data.

### 1seg TV (`oneseg_core.prx`)

`GET` and `POST` to addresses that come from the TV broadcast's data pages (BML). There is no address
in the firmware. Cookies are off, caching is on.

### Skype (`skype_main_plugin.prx`, `skype_skyhost.prx`)

`https://secure.skype.com/store/tiny/account.html` and `http://www.skype.com/mobile/` open in the
browser. Calls and chat use Skype's own protocol on raw sockets. The engine, `skype_skyhost`, is
stored encrypted and unpacks itself when it runs, so its hosts and messages cannot be read from the
file. It was left out of this analysis.

## 12. Local network, UPnP and STUN

| Traffic | Module | Sent | Expected |
|---|---|---|---|
| UPnP discovery, UDP `239.255.255.250:1900` | `pspnet_upnp` | `M-SEARCH` for `InternetGatewayDevice:1`, up to 6 times | Router's description address |
| UPnP description, HTTP to the router | `pspnet_upnp` | `GET` | Device XML |
| UPnP control, HTTP to the router | `pspnet_upnp` | SOAP `POST`: `AddPortMapping`, `DeletePortMapping`, `GetExternalIPAddress`, `GetStatusInfo` | SOAP reply with address, status or error |
| STUN, UDP `us.{env}.stun.playstation.net` | `pspnet_upnp` | [STUN](#stun) request | Public address, NAT type |
| STUN, UDP `{two letters}.{env}.stun.playstation.net`, port 3478 | `np_matching2` | [STUN](#stun) request | Same |
| Matching, TLS 443 and TCP 3478 to `agent-fqdn` | `np_matching2` | [Matching](#matching-np_matching2prx) messages | Same |
| Player to player, UDP | `np_matching2` | [Signalling](#player-to-player-signalling) packets | Same |
| PS3 search, UDP broadcast port 19293 | `ps3scan_plugin` | The four bytes `SRCH` | Reply of at least 156 bytes: type, 6-byte MAC address and 128-byte name *(both inferred)*, list of 12-byte ids |
| Buffalo AOSS, UDP port 22416 | `netconf_plugin_auto_bfl` | Setup messages on `192.168.11.x` | Wi-Fi settings |
| NEC router setup, UDP port 58881 | `netconf_plugin_auto_nec` | Setup messages | Wi-Fi settings |

The default port mapped for games is 3658, and 9293 for Remote Play.

### STUN

The older RFC 3489 form: a 20-byte header with a 16-byte random transaction id and no magic number.
`np_matching2` uses UDP port 3478. `pspnet_upnp` goes through the same code, but its port was not
seen being set *(inferred to be the same)*.

- **Sent:** a request, with `CHANGE-REQUEST` (ask for a reply from another address or port),
  `USERNAME`, a private attribute `0x8099` and `MESSAGE-INTEGRITY` when the test needs them.
- **Expected:** `MAPPED-ADDRESS`, `SOURCE-ADDRESS` and `CHANGED-ADDRESS`, all three required.
  `MESSAGE-INTEGRITY`, `0x8020` (the mapped address, scrambled) and `0x8099` are read if present.
- **Retries:** after 100 ms, doubling to 1.6 s, up to 9 sends.

### Matching (`np_matching2.prx`)

Runs only when a game uses online rooms. The host comes from the
[matching server list](#matching-server-list).

| Connection | Port | Used for |
|---|---|---|
| TLS | 443 | Login, message `0x1002` |
| Plain TCP, not encrypted | `port` from the list, else 3478 | Everything after login |
| Plain TCP to a second server | Given in a server reply, else 3478 | Messages `0x2001` and `0x3201` onwards |

The TLS side offers **SSL 3.0 only**. It checks the certificate against five built-in roots and
compares the host name from its first dot onwards, so any host under the same parent domain passes.

**Every message** has a 32-byte header, then attributes:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 2 | `12 01` |
| 2 | 2 | Total length, big-endian |
| 4 | 2 | Message number, big-endian |
| 6 | 1 | 0 in requests; result code in replies |
| 7 | 1 | 0 |
| 8 | 4 | Request id, returned in the reply |
| 12 | 4 | World or room the message is about |
| 16 | 16 | First 16 bytes of an HMAC-SHA1 over the message, with this field zero |

Login is not signed. `0x1001` and `0x1007` are signed with the first 16 bytes of the game's 128-byte
passphrase *(name inferred)*, other requests with a key from the login reply, and most messages
inside a room with a room key, which arrives encrypted with the login key *(inferred)*.

An attribute is a 16-bit big-endian number (low 12 bits identify it, the top 4 are flags), a 16-bit
length, then data. Some hold further attributes.

**Where the names come from.** The firmware has numbers only. Message and field names below are
Sony's, from the PS3 version of the same library as published in RPCS3's `sceNp2.h`. They were
matched by the event number each PSP call reports and by the position of each field in memory.
Names marked *(inferred)* had no such match.

| Message | Purpose | Attributes sent | Attributes read from the reply |
|---|---|---|---|
| `0x1001` | GetServerInfo | `10` `73` | `1d` |
| `0x1002` | Login | `0f` `10` `73`, NP id, `0c` `0d` `15` `11` `6f` | `14` `23` `22` `5d` `74` |
| `0x1003` | Create server context *(inferred)* | `29` | `5d` |
| `0x1006` | SetUserInfo | `5f` | none |
| `0x1007` | GetUserInfoList | `10` `73`, list of `0e` | `02` |
| `0x1008` | GetWorldInfoList | none | `02` of `5e` |
| `0x1200` | SearchRoom | `29`, `2e` for a lobby, `04` `05` `06` `07` `08` | `03` of `45` |
| `0x120c` | SearchRoom, random order | As above | `03` of `45` |
| `0x1202` | Room registration, internal *(inferred)* | `3a` `6c`, settings | `1f` |
| `0x1203`, `0x1204`, `0x1205`, `0x120a` | Internal, *(not determined)* | `3a` | none |
| `0x1206` | GetRoomMemberDataExternalList | `29` `3d` `05` | `02` of `4a` |
| `0x1207` | SetRoomDataExternal | `29` `3d` `6c`, settings | none |
| `0x1208` | GetRoomDataExternalList | `29` `3d` `05` | `02` of `45` |
| `0x1209` | Find the server for a new or existing room | `29` `2e` `3d` | `20` `1f` `3d` `02` `12` |
| `0x120b` | Internal, *(not determined)* | `29` `3d` | none |
| `0x2001` | Second server login | `23` `5d` `19` | `02` |
| `0x3200` | CreateJoinRoom | `23` `5d` `20` `0b` `40` `3f` `41` `46` `6a` `6d` `1c` `13` `48` `47` `42` `43` `57` `58` `59` | `24` `3a` `21` `71` `4b` |
| `0x3201` | JoinRoom | `23` `5d` `3e` `1c` `13` `46` `48` `20` `28` | `16` `24` `3a` `21` `71` `02` of `4b` |
| `0x3202` | LeaveRoom | `28` | `3a` |
| `0x3203` | GetRoomMemberDataInternalList *(inferred)* | `05` | `02` of `4b` |
| `0x3204` | SetRoomDataInternal | `06` `6a` `57` `58`, list of `16` | none |
| `0x3204` | SetSignalingOptParam | `6d` `69` | none |
| `0x3205` | GetRoomDataInternal | `05` | `71` |
| `0x3206` | SetRoomMemberDataInternal | `16` `1c` `13` `06` `59` `69` | `70` |
| `0x3207` | GetRoomMemberDataInternal | `16` `05` | `4b` |
| `0x3208` | SendRoomChatMessage | `44`, `1a` up to 1,024 bytes | `44` `75` |
| `0x320a` | SendRoomMessage | `44`, `1b` up to 1,024 bytes | `44` |
| `0x3210` | GrantRoomOwner | `16` `28` | none |
| `0x3211` | KickoutRoomMember | `16` `17` `28` | none |

`0x1209` runs first for both creating and joining, and its reply says which server to use. The code
can also add `6e` and `6c` to some of these, but no caller fills them in. In `0x3204`, the list of
`16` is the order in which members take over as owner.

**Attributes:**

| Number | Content |
|---|---|
| `01` | Raw data, inside another attribute |
| `02` | List |
| `03` | One page of search results: first entry, total, then a list |
| `04` | Search range: first entry and maximum, 16-bit each |
| `05` | Attribute numbers the caller wants back |
| `06` | Flag filter: 32-bit mask, then the flags in `40` or `49` |
| `07` | Number filter: operator (1 `=`, 2 `≠`, 3 `<`, 4 `≤`, 5 `>`, 6 `≥`), then `4c`–`53` |
| `08` | Data filter: operator, then `54` |
| `09`, `0a` | Host name; port and host name |
| `0b` | NP id: 16-byte online id and 8 more bytes |
| `0c`, `0d` | Online name (48 bytes); avatar address (up to 127 characters) |
| `0e`, `0f` | An online id; the player's own online id at login |
| `10` | Communication id |
| `11`, `12` | PSN ticket; entitlement id *(inferred)* |
| `13` | NAT type. The firmware always sends 2 |
| `14` | Number from the login reply, put in later message headers |
| `15` | The game's 128-byte passphrase |
| `16`, `17` | Member number; whether a kicked member stays blocked |
| `19` | One byte, *(not determined)* |
| `1a`, `1b` | Chat text; message data |
| `1c` | Team number |
| `1d` | Server number and status: 1 available, 2 unavailable, 3 busy, 4 maintenance |
| `1e` | Session the player is in |
| `1f` | Server address |
| `20`, `21`, `23` | Tokens: room server, room, session *(names inferred)* |
| `22`, `24` | Keys that sign later messages: login, room |
| `28` | Data shown to others when a member leaves or changes, up to 16 bytes |
| `29`, `2e` | World number; lobby number |
| `3a` | Room id |
| `3d`, `3e` | Room number; room number to join |
| `3f` | Most members, up to 64 |
| `40` | Room flags, below |
| `41` | Which group each slot belongs to: 64 slots, 4 bits each |
| `42`, `43` | Blocked players; allowed players |
| `44` | Recipients: a 16-byte table of slots |
| `45`, `71` | Room record, public; room record, for members |
| `46` | Room password, 8 bytes |
| `47`, `48` | Room group; group label, 8 bytes |
| `49` | Member flags. `0x80000000` is the owner |
| `4a`, `4b` | Member record, public; member record, for members |
| `4c`–`53`, `54` | Searchable numbers 1–8; searchable data |
| `55`, `56` | Public room data 1 and 2 |
| `57`, `58` | Members-only room data 1 and 2 |
| `59` | A member's data |
| `5d` | Server session token *(name inferred)* |
| `5e` | World record |
| `5f` | User data |
| `64` | Sender's NP id, online name and avatar |
| `69` | Always 1, *(not determined)* |
| `6a` | Which slots need the password, 64 bits |
| `6c`, `6e` | *(not determined)*, never filled in |
| `6d` | Signalling options |
| `6f` | 16-byte console id |
| `70` | Time of the update, 64 bits |
| `73` | Library version *(inferred)* |
| `74` | A time in seconds from the login reply, for keep-alive *(inferred)* |
| `75` | Whether the chat text was filtered |

Room flags (`40`): `0x80000000` owner passed on automatically, `0x40000000` closed, `0x20000000`
full, `0x10000000` hidden, `0x04000000` NAT type restricted, `0x02000000` prohibitive mode.

**Records**, fixed fields in order:

| Record | Fields | Then |
|---|---|---|
| `5e` world | World number u16, lobbies u16, most lobby members u32, lobby members now u32, rooms u16, room members now u32 | `12` if present |
| `45` public room | World u16, lobby u16, room u16, flags u32, most members u16, slots in use 16 bytes (2 bits per slot), password slots u64 | `41`, `4c`–`56`, owner as `0b` `0c` `0d`, `6c` |
| `4a` public member | Join time u64, role u8 (1 member, 2 owner) | `0b` `0c` `0d` |
| `71` members-only room | Room u16, flags u32, most members u16, slots in use 16 bytes, password slots u64 | `41`, list of `47`, `57` `58` `6d` |
| `4b` members-only member | Member number u16, join time u64, flags u32, team u8, NAT type u8 *(order of these two inferred)* | `0b` `0c` `0d` `59` `6e` |

`57` and `58` are a member number, an 8-byte time (zero when sent) and the data in `01`. `59` is the
same without the member number.

The server also sends messages on its own. The firmware passes them to the game as events, named in
the same way:

| Message | Event | Meaning |
|---|---|---|
| `0x3209`, `0x320b` | `0x2101`, `0x2102` | Chat, message |
| `0x320c`, `0x320f` | `0x1101`, `0x1102` | Member joined, left |
| `0x3212`, `0x3213` | `0x1105`, `0x1104` | Owner changed, room closed |
| `0x320e`, `0x320d` | `0x1106`, `0x1107` | Room data changed, member data changed |

#### Player-to-player signalling

UDP straight between consoles. The packets are neither encrypted nor signed. Types 1 and 2 are 88
bytes; type 3 is 1,112 bytes, the last 1,024 of them random.

| Offset | Size | Meaning |
|---|---|---|
| 0 | 1 | Type: 1 ping, 2 answer, 3 connection-speed probe *(names inferred)* |
| 4 | 32 | One player's NP id |
| 36 | 32 | The other player's NP id |
| 68 | 4 | Two 16-bit connection numbers |
| 72 | 8 | Time stamp. An answer repeats the ping's |
| 80 | 4 | Type 2: address the ping came from, XORed with the connection numbers. Type 3: a measured value |
| 84 | 2 | Type 2: port the ping came from, XORed the same way |

A ping is repeated every 0.5 s until answered, then sent every 10 s. Probes go out in pairs, eight
rounds 0.5 s apart and then about once a minute.

## 13. Addresses that are not calls

**Shown as text for the user to visit on a PC:** `http://pc.playstation.net/`,
`https://store.playstation.com/login.gvm`, `http://signup.playstation.net/`,
`http://www.jp.playstation.com/R/psn_mf`, `www.skype.com/eula`, `/tos` and `/privacy`.

**Identifiers in file formats:** W3C, Adobe, Octopus, NEMO and other XML namespaces in the Marlin
and Flash modules, the BML DTD `http://www.arib.or.jp/B24/DTD/bml_12_0.dtd`, and
`http://www.iec.ch` inside a colour profile.

**Typing shortcuts:** `http://www.` and similar in the on-screen keyboard.

**Unused as far as could be seen:** the names `c7y-basic`, `c7y-basic02`, `c7y-ranking` and
`c7y-ranking01` in `np_service.prx`.

## 14. Limits

- **Coverage.** Every file in `flash0` was searched for addresses, including all 61 `.rco` resource
  files after unpacking. All network-related modules were decompiled except `skype_skyhost`, whose
  code is encrypted. A second, more complete decompile turned up no further addresses.
- **PSP Go.** Unpacked from `661go.PBP` with `pspdecrypt -A` and compared file by file. The 31 Go-only files
  and their resources were searched for addresses. Of those, `netconf_bt_plugin`, `btdun` and `slide_plugin`
  were also decompiled.
- **Games.** Games and downloaded applications make their own calls, which are not here.
- **Names from elsewhere.** Many store and matching names come from RPCS3's PS3 definitions, matched by
  layout. The ranking bodies are the PS3's.
- **Still open:** some store fields, a few matching attributes and internal messages, and Skype. Whether
  PSP games send the ranking bodies exactly as the PS3 does needs a game to check.
- **Version strings.** Several headers say 6.60, 6.00, 4.00 or 2.00. That is what 6.61 contains.
