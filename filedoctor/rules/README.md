# Bundled YARA rules

`MALW_Eicar.yar` is copied verbatim from the Yara-Rules project:

https://github.com/Yara-Rules/rules/blob/master/malware/MALW_Eicar.yar

That ruleset is GPL-2.0. The license text is `LICENSE.GPL-2.0` in this directory.
File Doctor's own code is MIT and is not a derivative of these rules. The rules
are data the scanner compiles.

To add the rest of the ruleset, run `scripts/fetch-yara-rules.sh`. File Doctor
loads every `*.yar` file it can compile from this directory, from
`third_party/yara-rules`, and from `FILEDOCTOR_YARA_RULES`.
