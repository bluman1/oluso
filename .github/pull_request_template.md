## What this changes

<!-- One or two sentences, and the issue it fixes, if there is one. -->

## Decisions that change

<!--
Which requests now get a different verdict, from the diff of tests/conformance/vectors. Write "none" when none do.
A change to what Oluso decides comes with the vectors rebuilt: python -m tests.conformance.build
-->

## Checks

- [ ] `python -m unittest discover -s tests -t .` passes.
- [ ] `cd clients/js && npm test` passes, if the change touches the engine or `clients/js`.
- [ ] A rule pack change passes `python -m oluso check`, and this description gives the replay counts for catches and
      false alarms, with no logs.
- [ ] Nothing here is about one business, one attack, or one region, and nothing identifies a person.
