# Stock Buddy: Private portfolio encryption

This repository holds the code that encrypts a member's portfolio on [heystockbuddy.com](https://heystockbuddy.com) when they turn on **Private portfolio** in Settings. It's published so anyone can read it and check that the site runs exactly this code.

## How it works

- A random 256-bit AES-GCM key encrypts your portfolio in your browser.
- That key is locked twice: once with a key from your passkey (WebAuthn PRF extension), and once with a recovery key shown to you one time.
- Stock Buddy's servers only receive the encrypted portfolio and the two locked copies of the key. Your passkey, your recovery key and the unlocked key never leave your browser.
- The file makes no network requests.

## What it doesn't hide

- To show live prices, your browser asks Stock Buddy for quotes on the tickers you hold, so the server sees which tickers you look up. It doesn't see shares, costs or values.
- Display settings (default tab, currency, sort order) are stored unencrypted.
- Copies saved before you turned on Private portfolio remain in encrypted backups for up to 14 days.

## Checking the site runs this code

The site loads the file with a [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) hash. If the file differs from the hash by even one byte, your browser refuses to run it.

1. Compute the hash of the file in this repository:

   ```
   openssl dgst -sha384 -binary privacy-crypto-v1.js | openssl base64 -A
   ```

2. Compare it with the file the site serves, and with the hash the page pins:

   ```
   curl -s https://heystockbuddy.com/privacy-crypto-v1.js | openssl dgst -sha384 -binary | openssl base64 -A
   curl -s https://heystockbuddy.com/ | grep -o 'privacy-crypto-v[0-9]*\.js" integrity="[^"]*"'
   ```

All three should match the table below.

## Versions

A published version is never edited. A change becomes a new file (`privacy-crypto-v2.js`), added here with its hash. This repository's commit history is the record of every version.

| File | SHA-384 | Published |
|---|---|---|
| privacy-crypto-v1.js | `sha384-TcVKL2kQqnMx9eNeolplguaLUbeCrs+REBEJzjpt+QKDigTE33m00cTdC9bnX38s` | 2026-12-16 |

Questions: support@heystockbuddy.com
