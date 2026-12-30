# Converting the paper from ACM `acmart` to Springer `sn-jnl` (EMSE)

The paper is currently written in the ACM `acmart` template (`acmsmall-conf.tex`).
Empirical Software Engineering (EMSE, Springer) uses the Springer Nature LaTeX template (`sn-jnl`).
These steps convert it. The section text does not need to change.

## 1. Get the template

1. In Overleaf, open **New Project → Templates**, search for **"Springer Nature LaTeX Template"**, and open it.
2. Copy these files into the paper project:
   - `sn-jnl.cls`
   - all `.bst` files (`sn-basic.bst` is the one we use)
3. Keep from the current project:
   - `acmsmall-conf.tex` (rename it to `main.tex` if you like)
   - `sample-base.bib`
   - `cobcheck_arch.pdf`
4. Delete the files that are only needed by `acmart`:
   - `acmart.cls`, `ACM-Reference-Format.bst`, `acm*.bbx`, `acm*.cbx`, `acmdatamodel.dbx`
   - `acmsmall-biblatex.tex`, `acmsmall-submission.tex`, `acmguide.pdf`
   - `sample-franklin.png`, `sampleteaser.pdf`, `software.bib`
   - `architecture-diagram-chatgpt.png` (old figure, no longer used)

## 2. Replace the preamble and front matter

Replace everything from `\documentclass` up to and including `\maketitle` with:

```latex
\documentclass[pdflatex,sn-basic]{sn-jnl}

\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{tabularx}
\usepackage{array}
\usepackage{amsmath}
\usepackage{url}
\usepackage{xcolor}
%% add any other package the paper already loads (e.g. multirow, tikz)

\begin{document}

\title[COBCheck]{COBCheck: Article-Level GDPR Analysis of COBOL Systems with Cross-Program Data Flows}

\author*[1]{\fnm{First} \sur{Author}}\email{first.author@example.org}
\author[1]{\fnm{Second} \sur{Author}}
\affil*[1]{\orgdiv{Department}, \orgname{University}, \orgaddress{\city{City}, \country{Country}}}

\abstract{<paste the abstract text here, without \begin{abstract} and \end{abstract}>}

\keywords{COBOL, GDPR, static analysis, taint analysis, code property graph, legacy systems, privacy compliance, large language models}

\maketitle
```

`sn-basic` gives the Springer Basic (author–year) reference style.

## 3. Delete the ACM-only commands

Remove these wherever they appear:

- `\setcopyright{...}`, `\acmYear{...}`, `\acmDOI{...}`, `\acmConference{...}`, `\acmBooktitle{...}`, `\acmISBN{...}`
- the whole `\begin{CCSXML} ... \end{CCSXML}` block and every `\ccsdesc[...]{...}` line
- `\received{...}`, `\received[revised]{...}`, `\received[accepted]{...}`
- any `\Description{...}` inside figures
- the old `\begin{abstract} ... \end{abstract}` block (its text has moved into `\abstract{}`)
- `\bibliographystyle{ACM-Reference-Format}` (the class option sets the style)

## 4. Fix the citations (author–year style)

With `sn-basic`, a plain `\cite{key}` prints "Arzt et al. (2014)", which reads wrongly in parentheses.

- Find and replace `~\cite{` with `~\citep{`. This prints "(Arzt et al. 2014)".
- Where the authors are the subject of the sentence, use `\citet{}` instead, for example
  `Hjerppe et al.\ \cite{Hjerppe20} let developers ...` → `\citet{Hjerppe20} let developers ...`.
  Check the Related Work section in particular (Ferrara and Spoto, Hjerppe et al., Khedkar and Bodden,
  Khedkar et al., Pauck et al., Negri-Ribalta et al., Etezadi et al.).

## 5. Replace the end of the paper

Move the Data Availability text into a Springer "Declarations" section and end the file like this:

```latex
\backmatter

\section*{Declarations}

\bmhead{Funding}
<state the funding, or "Not applicable.">

\bmhead{Competing interests}
The authors declare no competing interests.

\bmhead{Data availability}
<paste the Data Availability text here, including the links>

\bmhead{Ethics approval}
Not applicable.

\bibliography{sample-base}

\end{document}
```

Delete the old `\section*{Data Availability}` heading once its text is moved.

## 6. Things that work unchanged

- Sections, subsections, `\paragraph`, labels and `\ref`.
- Tables, including `table*` and `tabularx` (EMSE is one column, so `table*` is just a normal-width table).
- The figure: `\includegraphics[width=\linewidth]{cobcheck_arch.pdf}`.
- `\url{...}`.

## 7. Review mode

Check the current EMSE submission guidelines to see whether the review is single-blind or double-blind.

- **Double-blind:** keep placeholder author names (as in step 2) and keep the anonymous link
  `https://anonymous.4open.science/r/COBCheck-compliance/` in the Data Availability text.
- **Single-blind:** put the real author names and affiliations in, and point Data Availability to the
  GitHub repository at a fixed tag (e.g. `paper-v1`).

## 8. Compile and check

1. Compile with pdfLaTeX, then BibTeX, then pdfLaTeX twice (Overleaf does this automatically).
2. The log should show no "undefined references", no "citation undefined" and no "Undefined control sequence".
3. Leftover ACM commands are the usual cause of "Undefined control sequence". Search for `\acm`, `\ccs` and `\received`.

---

## Pending fixes from the last check (do these before or after converting)

Line numbers refer to the uploaded `acmsmall-conf.tex`.

### References

| # | Where | Change |
|---|-------|--------|
| 1 | Lines 348 and 502 | Replace `Li2014IccTA` with `li2015iccta`, then delete the `Li2014IccTA` entry from the bib. |
| 2 | bib | Delete the duplicates `AndroidDataProtection24` (= `khedkar2024android`), `GDPRBenchAndroid` (= `ran2025gdprbench`) and `arzt2014flowdroid` (= `Arzt2014`). |
| 3 | bib | `Dolan2016LAVA`, `Pauck2018ReproDroid`, `negri2024understanding` and `etezadi2026classifier` are not cited, because two Related Work subsections were removed. Either restore "Benchmarks Built by Fault Injection" (recommended) or delete these entries. |
| 4 | Line 257, `\cite{Archon26}` | Remove the citation and delete the entry (a company blog without a URL). The sentence stands without it. |
| 5 | Line 257, `\cite{SecurePrivacy26}` | Replace it with `\cite{CMSTracker}` (entry below) and delete `SecurePrivacy26`. Check the fines figure on the site. |
| 6 | Line 261, `\cite{AWSTransform26,INCOM25}` | Change it to `\cite{AWSTransform26,microfocus_enterprise_analyzer}` and delete `INCOM25`. |
| 7 | `AWSTransform26` | Replace the vague URL `https://repost.aws/` with the exact page and add `note = {Accessed <date>}`. |
| 8 | Entries written from memory | Check the authors, venue and DOI on Google Scholar for `Li2025IRIS`, `Li2024LLift`, `Dau2024XMainframe`, `Qwen25Coder`, `vLLM`, `YaRN` and `XCOBOL`. |

```bibtex
@misc{CMSTracker,
  author       = {{CMS}},
  title        = {{GDPR} Enforcement Tracker},
  howpublished = {\url{https://www.enforcementtracker.com/}},
  year         = {2026},
  note         = {Accessed 30 December 2026}
}
```

### Text

| # | Where | Change |
|---|-------|--------|
| 1 | Line 293 | "followed by limitations and conclusions" → "followed by the conclusion". |
| 2 | Line 1003 | `\subsection{Threats to Validity}` → `\section{Threats to Validity}`. |
| 3 | Lines 679, 719, 726, 853, 875, 989 | Optional: remove the remaining semicolons in the Evaluation text. |
