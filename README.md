# readpeass

winPEAS and linPEAS print thousands of lines. readpeass turns them into a short, ranked list that says what
each problem means, why it matters, how to check it and how to fix it.

**Open it here: https://struttonpigeon.github.io/readpeass/**

![The Start here page, listing the most serious findings first](docs/start-here.jpg)

It only reads output you already have. It doesn't scan, exploit or change anything. Use these
tools only on systems you have permission to test.

## Use it

1. Open the [website](https://struttonpigeon.github.io/readpeass/). To use it without internet, download
   [`dist/index.html`](dist/index.html) and open that instead. There is nothing to install.
2. Choose **winPEAS** or **linPEAS** at the top. If you pick the wrong one, the page notices.
3. Paste the output, or drop in a saved file.
4. Press **Show results** and begin with **Start here**.

To add another piece or a second scan, use **Add more output** so that each one is read separately.

The page is a single file that works offline. A security policy built into it blocks network
requests, so your scan stays in the page.

**Taking an exam?** The page only sorts and explains text you give it, using fixed rules and no AI. Exam
rules differ, so check that yours allows outside websites and tools, and download the page beforehand in
case you lose internet access.

### Getting good output

| Situation | What to run |
|---|---|
| winPEAS.exe, save to `out.txt` | `.\winPEASany.exe log` |
| winPEAS.exe, one part at a time | `.\winPEASany.exe quiet servicesinfo` |
| winPEAS.ps1, save to a file | `.\winPEAS.ps1 *> scan.out` |
| linPEAS, save to a file | `./linpeas.sh \| tee /tmp/scan.out` |

Don't save winPEAS.ps1 output as `.txt` or `.log`. It searches those files for passwords, so it can
end up reading its own output and growing without limit.

## What it does

- **Repairs messy pastes.** It handles lost colours, garbled heading symbols (`????`, `ÉÍÍ¹`, `â•”`),
  lines cut at the window width, doubled blank lines, shell prompts and a missing start.
- **Cuts noise.** Normal results, such as access held only by administrators, are counted
  instead of listed.
- **Keeps the rest visible.** Lines that look important but have no explanation go under
  **Needs review**, and the full text is under **Raw output**.
- **Hides secrets** until you press **Show secrets**.
- **Opens large scans.** Files up to 300 MB are accepted.

## Limits

- **Findings are leads, not proof.** winPEAS reports possibilities. Check each one.
- **No findings doesn't mean secure.** Only known wording is recognized.
- **Hiding secrets is best effort.** Look before you share a screenshot, and delete scans you no
  longer need.
- **winPEAS.ps1 registry results** have been tested only with made-up data.
- **winPEAS.exe scans** have been tested only with made-up data based on its source code.
- **linPEAS** has been tested on one real scan, from Kali Linux.
- **Not supported:** `winPEAS.bat`, and the macOS checks in linPEAS.

## Develop

Every push to `main` runs the tests, then updates the website if they pass.

Needs a current version of [Node.js](https://nodejs.org).

```
npm install
npm run dev        # run it locally
npm test           # run the tests
npm run typecheck
npm run build      # rebuild dist/index.html
```

On Windows, `npm run typecheck` crashes if the project folder's path is very long (260-character
limit). Use a shorter path.

| Folder | Purpose |
|---|---|
| `src/parser` | Decodes text, repairs pastes, splits sections |
| `src/rules` | Findings, ranking and hiding secrets |
| `src/linux` | The same for linPEAS |
| `src/ui` | The page |
| `src/sample` | Made-up scans for the examples and the tests |

**To add a finding,** add an entry to a file in `src/rules` and an example to `rules.test.ts`. The
tests fail if a rule has no example. winPEAS.ps1 wording lives in `src/rules/ps1.ts`, with its
examples in `ps1.test.ts`. linPEAS findings are in `src/linux/rules.ts`, with examples in `linux.test.ts`. Rules follow the wording in PEASS-ng commit `f96ba75`, so a later
winPEAS release may need updates.

## Credits

Reads the output of [PEASS-ng](https://github.com/peass-ng/PEASS-ng) by Carlos Polop. This is a
separate project and isn't affiliated with it.

## Licence

[MIT](LICENSE). The built page includes [React](https://react.dev), which is also
MIT-licensed ([notice](THIRD-PARTY.md)).
