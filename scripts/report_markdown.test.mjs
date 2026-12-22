/**
 * Tests of the Markdown report as a Markdown reader sees it, for Node's own
 * runner: pre-commit runs them, or `node --test scripts/report_markdown.test.mjs`.
 *
 * micromark, which markdownlint brings, reads GitHub's tables, footnotes, and
 * links of bare URLs. GitHub's own reader differs from it for one text: it also
 * links an e-mail address whose `@` is escaped by a backslash.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { micromark } from "micromark";
import { gfmAutolinkLiteral, gfmAutolinkLiteralHtml } from "micromark-extension-gfm-autolink-literal";
import { gfmFootnote, gfmFootnoteHtml } from "micromark-extension-gfm-footnote";
import { gfmTable, gfmTableHtml } from "micromark-extension-gfm-table";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// Text that a registry or a manifest could hold, in every field of a report.
const hostile = [
  "right&#x202E;left &#8238; &amp;lt; &copy;",
  "http://a.example/x https://b.example/y ftp://c.example",
  "HTTPS://d.example www.e.example WWW.f.example",
  "someone@g.example a.b+c@h.example-i.example mailto:x@j.example",
  "a_@k.example l@m_.example \\n@o.example",
  "[p](https://p.example) ![q](https://q.example/q.png) [r]: https://r.example",
  "<https://s.example> <a href=https://t.example>t</a> <!-- u --> <script>v()</script>",
  "**w** __x__ *y* _z_ `code` ``co`de`` [^1] | cell \\| cell",
  "ends in a backslash \\",
];

// Prints, as JSON, for each text of stdin the text as a report shows it and a
// report that holds it in every field.
const program = `
import json, sys
from licenseal.models import *
from licenseal.report import _printable, render_markdown

def report(text):
    def result(**fields):
        dependency = Dependency(text, "", Ecosystem.NPM, source=text, **fields)
        info = LicenseInfo(
            dependency, text, text, resolved_version=text,
            reviewed_license_id=text, review_note=text,
        )
        return CompatibilityResult(info, RiskLevel.UNKNOWN, CompatibilityVerdict.UNKNOWN, text)
    return AnalysisReport(
        project_license=text,
        project_license_assumption=text,
        results=[result(), result(depth=1, direct_ancestors=(text, text))],
        read_diagnostics=[ReportDiagnostic(text, text, kind) for kind in ("gap", "estimate")],
    )

sys.stdin.reconfigure(encoding="utf-8")
texts = json.load(sys.stdin)
print(json.dumps([[_printable(text), render_markdown(report(text))] for text in texts]))
`;

const entities = { "&lt;": "<", "&gt;": ">", "&quot;": '"', "&amp;": "&" };

/** The text that a reader of `html` sees. */
function shown(html) {
  return html
    .replace(/<!--.*?-->|<[^>]*>/gs, "")
    .replace(/&(?:lt|gt|quot|amp);/g, (entity) => entities[entity])
    .replace(/\s+/g, " ")
    .trim();
}

describe("the Markdown report", () => {
  let reports;

  before(() => {
    const { status, stdout, stderr } = spawnSync("uv", ["run", "python", "-c", program], {
      cwd: root,
      encoding: "utf8",
      input: JSON.stringify(hostile),
    });
    assert.equal(status, 0, stderr);
    reports = JSON.parse(stdout);
  });

  for (const [index, name] of hostile.entries()) {
    it(`shows as plain text: ${name}`, () => {
      const [printed, markdown] = reports[index];
      const html = micromark(markdown, {
        // As GitHub does: raw HTML is not shown as text.
        allowDangerousHtml: true,
        extensions: [gfmTable(), gfmAutolinkLiteral(), gfmFootnote()],
        htmlExtensions: [gfmTableHtml(), gfmAutolinkLiteralHtml(), gfmFootnoteHtml()],
      });

      // The links of the report's own: the package's page, and the manifest.
      const links = [...html.matchAll(/<a\b[^>]*>/g)].map(([tag]) => tag);
      assert.ok(links.length > 0);
      for (const link of links) {
        assert.match(link, /^<a href="(?:https:\/\/www\.npmjs\.com\/package\/|(?![a-z][a-z0-9+.-]*:))[^"]*">$/i);
      }
      const tags = new Set([...html.matchAll(/<\/?([a-z][a-z0-9]*)/gi)].map(([, tag]) => tag));
      const own = ["h1", "h2", "p", "strong", "em", "code", "a", "ul", "li"];
      const table = ["table", "thead", "tbody", "tr", "th", "td"];
      assert.deepEqual([...tags].filter((tag) => ![...own, ...table].includes(tag)), []);
      // The emphasis of the report's own: two labels, and the last line.
      assert.equal(html.match(/<strong>/g).length, 2);
      assert.equal(html.match(/<em>/g).length, 1);

      const cells = [...html.matchAll(/<td>(.*?)<\/td>/gs)].map(([, cell]) => shown(cell));
      const text = printed.replace(/\s+/g, " ").trim();
      const label = `${text} (${text})`;
      const fixed = ["npm", "prod"];
      const verdict = ["unknown", "?"];
      const review = [text, text, text];
      assert.deepEqual(cells, [
        ...[label, ...fixed, text, text, ...verdict],
        ...[`└─ ${label} (also: ${text})`, ...fixed, text, text, ...verdict],
        ...[text, text],
        ...[text, text],
        ...[label, ...review],
        ...[label, ...review],
      ]);
      const [first, ...items] = [...html.matchAll(/<(p|li)>(.*?)<\/\1>/gs)].map((m) => shown(m[2]));
      assert.equal(first, `Project license: ${text} (assumed: ${text})`);
      assert.equal(items.filter((item) => item === `? ${text}`).length, 2);
    });
  }
});
