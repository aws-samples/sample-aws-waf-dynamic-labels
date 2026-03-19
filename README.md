# AWS WAF Dynamic Label Interpolation

## What is dynamic label interpolation?

AWS WAF labels classify requests at evaluation time — Bot Control identifies bot categories, signal strengths, and bot names; Account Takeover Prevention flags credential stuffing; your own rules apply custom labels. Until now, acting on these labels required static, one-to-one mappings: one rule per label value, with hardcoded strings in headers and response bodies.

Dynamic label interpolation introduces `${namespace:}` syntax that resolves label values inline. Instead of writing hundreds of rules to map each bot category to a header value, a single rule with `${awswaf:managed:aws:bot-control:bot:category:}` resolves to whatever label the request carries — `scraping`, `search_engine`, `advertising`, etc.

### Where interpolation works

| Surface                           | Example                                                                                                     |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| **Custom request headers**  | `"value": "${awswaf:managed:aws:bot-control:bot:category:}"` — forwards resolved label to your origin    |
| **Custom response bodies**  | `"Content": "Your IP: ${awswaf:ip:}"` — embeds values in block/challenge pages                           |
| **Custom response headers** | `"Value": "/verify?ip=${awswaf:ip:}&rid=${awswaf:request_id:}"` — dynamic redirects with request context |

### Resolution behavior

- **Single label**: Resolves to the terminal value (e.g., `scraping`)
- **Multiple labels**: Comma-separated list (e.g., `non_browser_user_agent,automated_browser`)
- **No match**: Empty string

### Synthetic labels

Built-in values resolved from request context: `${awswaf:ip:}`, `${awswaf:request_id:}`, `${awswaf:ja3:}`, `${awswaf:ja4:}`.

## Demo use cases

This CDK project deploys a WAF WebACL with Bot Control V5 (targeted, count mode) and path-based rules that demonstrate each interpolation surface. A Lambda Function URL echoes all request headers as JSON so you can inspect the resolved values.

| Priority | Rule                       | What it demonstrates                                                                                                           |
| -------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| 50       | `challenge-root`         | Challenge on `/` to generate WAF token (enables fingerprint/token ID)                                                        |
| 100      | `bot-control`            | Bot Control V5 targeted in count mode — generates labels for downstream rules                                                 |
| 150      | `classify-tier`          | **Custom labels**: matches `x-api-key` header, applies `app:tier:enterprise` via `ruleLabels`                      |
| 160      | `forward-tier`           | **Custom label interpolation**: resolves `${app:tier:}` into `x-customer-tier` header                                |
| 300      | `block-with-custom-page` | **Response body interpolation**: `${awswaf:ip:}` and `${awswaf:request_id:}` in a block page                         |
| 400      | `verify-redirect`        | **Response header interpolation**: `${awswaf:ip:}` and `${awswaf:request_id:}` in a 302 `Location` header          |
| 500      | `app-signalling`         | **Request header interpolation**: forwards 6 namespaces (category, name, signals, fingerprint, token ID, client IP)      |
| 700      | `cache-segmentation`     | **Request header + CloudFront cache key**: `${awswaf:managed:aws:bot-control:bot:category:}` drives cache segmentation |

## Deploy

```bash
cd demo
npm install
cdk bootstrap --region us-east-1   # if not already bootstrapped
cdk deploy
```

Deploys to **us-east-1** (required for CloudFront-scoped WAF).

## Testing

### Application signalling (`/app-signalling/`)

```bash
curl -s https://<distro>/app-signalling/ | jq .wafHeaders
```

Bot Control labels resolve into headers: `x-waf-bot-category`, `x-waf-bot-name`, `x-waf-bot-signals`, `x-waf-fingerprint`, `x-waf-token-id`, `x-waf-client-ip`.

### Custom labels (any path with `x-api-key` header)

```bash
curl -s -H "x-api-key: pk_enterprise_12345" https://<distro>/app-signalling/ | jq .wafHeaders
```

`x-customer-tier` resolves to `enterprise`.

### Custom block page (`/block-page/`)

```bash
curl -v https://<distro>/block-page/
```

Returns 403 with HTML body containing your interpolated IP and WAF request ID.

### Verify redirect (`/verify`)

```bash
curl -v https://<distro>/verify
```

Returns 302 with `Location: /verify?ip=<interpolated-ip>&rid=<interpolated-request-id>`.

### Cache segmentation (`/cache-segment/`)

```bash
curl -s https://<distro>/cache-segment/page | jq .wafHeaders
```

CloudFront includes the resolved `x-waf-bot-category` header in the cache key, producing separate cache entries per bot classification.

### Browser vs. curl

Open `/` in a browser first — the Challenge rule generates a WAF token cookie. Subsequent requests include the token, populating fingerprint and token ID headers. With curl, Bot Control still generates `bot:category` labels but token-dependent values won't be populated.

## Cleanup

```bash
cdk destroy
```

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the LICENSE file.
