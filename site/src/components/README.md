# Site components

The look: a night header with one small drawing, the cloth border, the dotted road, flat shapes. Shared styles and
colour tokens are in `src/styles/global.css`; a page needs its own `<style>` only for something used once.

| Component | Use it for |
|---|---|
| `PageHead` | The top of every page but the home page. `<PageHead title="Ban repeat offenders" drawing="gate" crumbs={[['Recipes', '/recipes/']]}><p>One or two sentences.</p></PageHead>`. `slot="more"` holds buttons (`class="btn sun"`, `class="btn line"`). |
| `Drawing` | One scene, 240 x 200. In the body of a page use `<Drawing name="bell" framed />` inside something about 15rem wide. The names are the `DrawingName` type; to add one, draw it on `y = 188` with the constants at the top of the file, no outlines. |
| `Spot` | A round mark for a flow or a list. `parse`, `inspect`, `sink`, `watch` always mean Layers 1 to 4. |
| `Flow` | A path of steps on the dotted road. It turns vertical on a phone by itself. Keep it to 3 to 5 steps and a short sentence each. |
| `Fold` | Detail most readers can skip: long tables, test notes, full files. Never a safety warning, a "can break on upgrade" note, or a limit that changes what the reader should do. |
| `Does` | What a check does on a fresh install: `block`, `log` or `off`. |
| `Bars` | One measured series, value printed beside each bar. |
| `FitTable` | A table that stacks into blocks on a phone. |

For recipe pages (`src/pages/recipes/`), built on `layouts/Recipe.astro` and the list in `src/data/recipes.ts`:

| Component | Use it for |
|---|---|
| `GuideCode` | A command or output from a guide in `docs/integrations/`, read at build time: `<GuideCode guide="smarter-bans" has="text in the block" />`. Do not type such text into a page. |
| `FileList` | The files of a recipe, with links, and where each one goes. A file that does not exist stops the build. |
| `RepoFile` | One short file, whole, in a `Fold`. |
| `GetFiles`, `LogReader` | Wording that several recipes share. |

To add a recipe: an entry in `recipes.ts`, a page with the same name, and the headings that `test/recipes.test.mjs` asks for.

```astro
<Flow label="From a log line to a slower visitor" steps={[
  { mark: 'worker', title: 'Howdah', text: 'Writes one line.' },
  { mark: 'line', title: 'Your log reader', text: 'Counts lines per address.' },
  { title: '', split: [
    { mark: 'bell', title: 'A few', text: 'You get a message.' },
    { mark: 'ban', title: 'Many', text: 'The address waits.' },
  ] },
]} />
```

Plain classes for text: `.note` (a warning or limit that must be seen), `.slip` with `.slip-say` (an event told as a
sentence), `.checks` (name, sentence, `<Does>`), `.duo` (two columns), `.links` (a list of links with a line each),
`.steps` (numbered steps), `pre.fold` (wraps instead of scrolling).

Rules: a link target (`id`) goes on a heading outside a `Fold`. Drawings are hidden from screen readers unless `label` is
set, so say the same thing in text. No capitals-only labels, no arrows after links, nothing loaded from another host.
