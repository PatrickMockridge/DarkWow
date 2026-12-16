# Payments

Using the tokens we minted, we can make payments to other addresses.
For this tutorial we will use a dummy recipient, but you can also test
this with friends by replacing the recipient address with your friend's
address.

Let's try to send some `DRKW` tokens to
`DZnsGMCvZU5CEzvpuExnxbvz6SEhE2rn89sMcuHsppFE6TjL4SBTrKkf`:

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml darkwow wallet transfer 269000000 DRKW DZnsGMCvZU5CEzvpuExnxbvz6SEhE2rn89sMcuHsppFE6TjL4SBTrKkf
```

Amounts are integer base units: 2.69 DRKW = 269,000,000 base units (1 DRKW =
100,000,000 base units). The wallet also requires an identity: `WALLET_NAME`
selects the `keys.toml` section and `--keys`/`KEYS_FILE` names the file.

The wallet builds the transaction, prints it base64-encoded, and broadcasts
it to the network automatically — no confirmation prompt and no pipe to
`broadcast` needed. (`broadcast` exists for re-broadcasting a transaction
you already have: it reads raw serialized `dwow_serial` transaction bytes
from **stdin**, unlike `transfer` which assembles one fresh.)

Once confirmed within a block,
`DZnsGMCvZU5CEzvpuExnxbvz6SEhE2rn89sMcuHsppFE6TjL4SBTrKkf` will receive
the tokens you've sent.

![pablo-waiting1](img/pablo1.jpg)

We can now see the spent coin in our wallet:

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet wallet capabilities

<cap_id> value=1999442971 token=241vANigf1Cy3ytjM1KHXiVECxgxdK4yApddL8KcLssb
```

(`wallet capabilities`, alias `coins`, prints one compact line per held
capability: `<cap_id> value=<raw base units> token=<asset-id bs58>`. Note that
`darkwow wallet ...` forwards only the arguments after `wallet` verbatim to
`dwow_wallet`, whose wallet subcommands are nested under `wallet`; use
`darkwow wallet wallet capabilities` or call `dwow_wallet` directly.)

We have to wait until the next block to see our change reappear in
our wallet. `wallet balance` is a SQLite-only CLI path that prints one
space-separated line per retained asset: `<asset_id_bs58> <raw_u64>` (no
aliases, decimal formatting, or tabs):

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet wallet balance

241vANigf1Cy3ytjM1KHXiVECxgxdK4yApddL8KcLssb 1999442971
```

`wallet balance --porcelain` instead prints `asset_id<TAB>amount`. (If nothing
has been scanned yet, the default output is `No retained balances found`.)
