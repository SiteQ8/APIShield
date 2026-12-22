<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="APIShield">
  </picture>
</p>
<!-- /logo -->

# APIShield

One Python file that tests a REST API against the ten categories of the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/). It writes what it found to a JSON file and an HTML page.

![The HTML report of a sample run, with a score of 45% and 11 findings from 10 tests](docs/report.webp)

The picture is the report of a sample run. The API and its answers are invented. The same sample is on the [project page](https://siteq8.github.io/APIShield/).

## Before you run it

A run only reads. It asks your paths with GET and tries five common logins on the usual sign-in paths, which can lock an account that counts failures.

`--write` also sends real POST, PUT, PATCH and DELETE requests, with the token you give it. An API that accepts them can lose data, so keep it for a test copy. Test only APIs you own or have written permission to test.

## Run it

It needs Python 3.8 or later and the `requests` library. Everything runs on your machine, and the only address it contacts is the one you give it.

```bash
git clone https://github.com/SiteQ8/APIShield.git
cd APIShield
pip install requests

python3 apishield.py -u https://api.example.com -e /orders/1042,/checkout
```

Without `-e` it tries five common paths: `/`, `/api`, `/api/v1`, `/users` and `/api/users`. The first test needs a path with an ID in it, such as `/orders/1042`.

```bash
# with a token, or any other header
python3 apishield.py -u https://api.example.com -e /orders/1042 -H "Authorization: Bearer TOKEN"

# on a test copy, with the requests that can change data
python3 apishield.py -u https://test-copy.example.com -e /orders/1042 --write

# two tests only
python3 apishield.py -u https://api.example.com --tests API4,API8

# an internal test system with its own certificate
python3 apishield.py -u https://staging.example.com:8443 --no-verify
```

| Option | What it does |
|---|---|
| `-u`, `--url` | Address of the API, required |
| `-e`, `--endpoints` | Paths to test, separated by commas |
| `-H`, `--header` | A header to send with each request, can be repeated |
| `--tests` | The tests to run, all ten if left out |
| `--write` | Also send POST, PUT, PATCH and DELETE to your paths. For a test copy |
| `--timeout` | Seconds to wait for an answer, 10 if left out |
| `--no-verify` | Accept a certificate that does not check out |
| `--version` | Print the version and stop |

## What each test does

| Test | Category | What it sends and looks for | Severity |
|---|---|---|---|
| API1 | Broken object level authorization | Asks for other IDs in a path that holds one: a number plus 1, minus 1, plus 100 and plus 999, or an invented UUID or ObjectID. A record that comes back is a finding | Critical |
| API2 | Broken authentication | Tries five common logins on ten usual sign-in paths, and asks for your admin, user, settings, config and private paths without `Authorization` and `X-API-Key` | Critical |
| API3 | Broken object property level authorization | Reads each JSON answer for 18 field names that should stay on the server, such as `password`, `api_key`, `salary` and `is_admin` | High |
| API4 | Unrestricted resource consumption | 20 requests in a row, waiting for a 429 or a rate limit header, then a page size of 999,999, and with `--write` a body of 100 KB | High |
| API5 | Broken function level authorization | 25 administration and debug paths with GET. With `--write` also with POST, PUT and DELETE, and DELETE, PUT and PATCH on your own paths | Critical |
| API6 | Unrestricted access to sensitive business flows | Picks out paths with one of 17 words such as `checkout`, `transfer` and `otp`, and reports those whose answer has neither a CAPTCHA nor a CSRF header | Medium |
| API7 | Server side request forgery | Three loopback addresses in 24 parameter names such as `url`, `callback` and `webhook`, reading the answer for signs of an internal page | High |
| API8 | Security misconfiguration | The origins CORS accepts, six security headers, the `Server` and `X-Powered-By` headers, error pages that say too much, and the TRACE, TRACK and DEBUG methods | Medium |
| API9 | Improper inventory management | 51 paths that are easily forgotten: API documentation, old versions, debug pages, `.git` and `.env` | Medium |
| API10 | Unsafe consumption of APIs | Test strings of six kinds (SQL, NoSQL, script, template, command and path) in the query, and with `--write` in a JSON body, reading the answer for an error, a result or a tag that is not there without them | High |

## The report

Both files are saved in `apishield_reports`. Each finding has the path, the risk and a fix. The score is 100 less 5 for each finding, whatever its severity, so use it to compare two runs on one API, not two APIs with each other.

An answer of 200, or a word on a page, can have a good reason. Repeat the request by hand before you report a finding.

## Limits

- It does not test whether a request to create or change a record accepts extra fields, which is the other half of API3.
- It does not sign in, renew a token or read an OpenAPI file.
- It reads REST answers. A GraphQL address is only noticed if it answers.

To add a test, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a weakness in the tool itself, see [SECURITY.md](SECURITY.md).

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

APIShield is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The tool follows the OWASP list. When a new edition comes out, what changed in the list shows what to revise in the chapter on applications. It adds:

- The ten risks of an API, each with the request that reveals it (chapter 9, Application Security and Open Banking)
- What an API gateway should refuse, from a burst of requests to a forgotten path (chapter 11, Security Architecture in Practice)
- A sample report that shows how a finding is written, with its risk and its fix (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/APIShield/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;APIShield ملف واحد بلغة بايثون يختبر واجهات البرمجة وفق الفئات العشر التي نشرتها OWASP عام 2023، وهو لمن يبني واجهة أو يراجع أمنها.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تسير الأداة على قائمة OWASP، فإذا صدرت نسخة جديدة من القائمة دل ما تغير فيها على ما يحتاج إلى مراجعة في فصل التطبيقات.

- مخاطر واجهات البرمجة العشرة، ومع كل منها الطلب الذي يكشفه (الفصل 9، أمن التطبيقات والتطوير الآمن)
- نموذج تقرير يبين كيف تكتب الملاحظة بخطرها وطريقة إصلاحها (الفصل 9، أمن التطبيقات والتطوير الآمن)
- ما ينبغي أن ترده بوابة الواجهات، من كثرة الطلبات إلى المسارات المنسية (الفصل 13، المعمارية الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/APIShield/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
