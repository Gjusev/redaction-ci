# Benchmark

```sh
python benchmark/synthetic.py /tmp/corpus 50
python benchmark/score.py /tmp/corpus
```

`synthetic.py` writes PDFs with a made-up name in a line of text. Ten kinds hide the name badly, ten kinds hide it well or do not hide anything. The seed is fixed.

Results of 23 December 2026, 50 files per kind, 95% Wilson intervals:

| | v0.2.1 | v0.3.0 |
|---|---|---|
| leaks found | 59/500 = 11.8% (9.3 to 14.9) | 500/500 = 100% (99.2 to 100) |
| false alarms | 9/500 = 1.8% (0.9 to 3.4) | 0/500 = 0% (0 to 0.8) |

I wrote both the detector and these files, so 100% says that the known cases work. It does not say how many real leaks it finds.

As a check on files I did not make, I ran it on the PDF test files of [PDF.js](https://github.com/mozilla/pdf.js/tree/master/test/pdfs), which are ordinary and deliberately broken documents. Of 1,111 readable files, v0.2.1 failed 16 and v0.3.0 fails 9. I looked at the 9: three do hide text that can be copied, the others are a logo, a title drawn twice and test drawings. Two files with endless patterns were left out, because they never finish rendering. The action reports such files as errors after 120 seconds.
