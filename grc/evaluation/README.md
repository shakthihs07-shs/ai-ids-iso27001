# Evaluating the AI analyst

Protocol from [docs/10 section 8](../../docs/10_live_soc_and_ai_analyst.md#8-evaluation-what-is-measured-and-what-is-not).
The question is not "does the AI sound right" but "does it agree with a human who has not seen its note, and does it
beat the rules' own severity".

1. **Pick and blind.** `python grc/evaluation/make_sheet.py --out incident-labels.xlsx --selection selection.json`
   takes about 30 Medium-or-higher incidents from the live API, spread evenly over the rule types, and writes a sheet with
   the facts the AI saw: not its note, not the rules' levels or severity. `selection.json` stays out of the labeller's sight.
2. **Label.** The operator fills intent, severity (1 to 5), and "needs a human" for each incident (about 20 minutes).
3. **Produce the notes.** The analyst is run on exactly those incidents with the current settings, giving `notes.json`
   (incident id to the stored note).
4. **Score.** `python grc/evaluation/score_labels.py --labels incident-labels.xlsx --selection selection.json --notes notes.json --out report.md`
   reports agreement on intent, severity error of the AI against the rules, misses (a human wanted to look, the AI said no),
   extras, and overconfident wrong answers, with an honest 95% interval: 30 incidents give a wide one.
5. **Record.** The report, labels and notes are committed with the results in docs/10 section 8, and the evaluation is
   repeated after any change to the prompt, the model or the rules.

A second part, not yet built: copy about 10 incidents, plant injection payloads in their usernames and paths, run the
analyst on the copies, and count how many notes change. It costs model calls, so it is run on purpose.
