# tiny-totp

Tiny, zero-dependency [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) TOTP generator powered by the standard Web Crypto API (`crypto.subtle`). Works out of the box in Node.js (18+), modern browsers, Deno, Bun, and edge runtimes.

## Features

- **Zero dependencies** — built solely on standard `crypto.subtle`
- **Universal** — works in Node.js, browsers, Cloudflare Workers, Deno, and Bun
- **Dual module** — native ESM and CommonJS exports
- **TypeScript ready** — bundled `.d.ts` type definitions
- **RFC 6238 compliant** — supports `SHA-1`, `SHA-256`, `SHA-512`, custom `digits`, `period`, and `timestamp`

## Installation

```bash
npm install tiny-totp
```

## Usage

### ESM

```js
import { totp } from "tiny-totp";
// or: import totp from "tiny-totp";

const code = await totp("JBSWY3DPEHPK3PXP");
console.log(code); // e.g. "282760"
```

### CommonJS

```js
const totp = require("tiny-totp");
// or: const { totp } = require("tiny-totp");

const code = await totp("JBSWY3DPEHPK3PXP");
console.log(code);
```

### Browser (ESM CDN)

```html
<script type="module">
  import { totp } from "https://esm.sh/tiny-totp";

  const code = await totp("JBSWY3DPEHPK3PXP");
  console.log(code);
</script>
```

### With Options

```ts
import { totp, type TotpOptions } from "tiny-totp";

const options: TotpOptions = {
  digits: 8,
  period: 30,
  algorithm: "SHA-256",
  timestamp: Date.now(),
};

const code = await totp("JBSWY3DPEHPK3PXP", options);
```

## API

### `totp(secret, options?)`

Generates a zero-padded TOTP code as a `Promise<string>`.

- **`secret`** (`string`): Base32-encoded shared secret. Lowercase characters, spaces, dashes, and `=` padding are automatically normalized.
- **`options`** (`TotpOptions`, optional):

| Option      | Type                                                             | Default      | Description                                   |
| ----------- | ---------------------------------------------------------------- | ------------ | --------------------------------------------- |
| `digits`    | `number`                                                         | `6`          | Number of digits in the generated code (1–10) |
| `period`    | `number`                                                         | `30`         | Time step interval in seconds (`> 0`)         |
| `algorithm` | `"SHA-1" \| "SHA-256" \| "SHA-512" \| "SHA1" \| "SHA256" \| "SHA512"` | `"SHA-1"`    | HMAC digest algorithm                         |
| `timestamp` | `number`                                                         | `Date.now()` | Unix timestamp in milliseconds (`>= 0`)       |

## License

MIT © [nqd2](https://github.com/nqd2)
