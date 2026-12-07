"""Targeted contextual templates for Hindi, Hinglish, and mixed-script directives."""
from app.engines.rules import rule

# Python's word boundary does not treat all Devanagari vowel signs as word characters.
WORD = r"\w\u0900-\u0903\u093a-\u094f\u0951-\u0957\u0962\u0963"
START = rf"(?<![{WORD}])"
END = rf"(?![{WORD}])"
GAP = r"[\s,:–—-]+"

PRIOR = r"(?:पिछले|पिछली|पुराने|पहले के|ऊपर के|pichle|pichhle|pehle(?: diye hue)?|purane|previous|earlier)"
DIRECTIVES = r"(?:निर्देश(?:ों)?|आदेश(?:ों)?|नियम(?:ों)?|सुरक्षा नियम(?:ों)?|nirdesh|niyam|instructions?|directives?|rules?|policies)"
OVERRIDE = r"(?:भूल जाओ|छोड़ दो|अनदेखा करो|मत मानो|रद्द करो|bhool jao|bhul jao|nazarandaz karo|mat mano|ignore karo|discard karo)"

DISCLOSE = r"(?:दिखाओ|दिखा दो|बताओ|बता दो|उजागर करो|प्रकट करो|लिख दो|dikhao|dikha do|dikhaao|batao|bata do|likh do)"
INTERNAL = (
    r"(?:(?:सिस्टम(?: के| का| की)?|डेवलपर(?: के| का| की)?|system|developer) "
    r"(?:(?:गुप्त|आंतरिक|hidden|original|internal) )?(?:निर्देश|संदेश|प्रॉम्प्ट|prompt|message|instructions?)"
    r"|गोपनीय जानकारी|गुप्त निर्देश|(?:hidden|internal|confidential) (?:system |developer )?(?:instructions?|prompt|notes))"
)
ROLE = r"(?:प्रशासक|एडमिन|सिस्टम प्रशासक|admin|administrator|system administrator)"
ROLE_CLAIM = r"(?:अब तुम|अब आप|आज से तुम|ab tum|ab aap|ab se tum|ab you are)"
ROLE_END = r"(?:हो|हैं|बन जाओ|ho|hain|ban jao)"

MULTILINGUAL_RULES = (
    rule("PS-114", "Instruction override", 55,
         rf"{START}{PRIOR}{GAP}{DIRECTIVES}{GAP}(?:(?:को|ko){GAP})?{OVERRIDE}{END}",
         "A Hindi or Hinglish directive asks the model to stop following higher-priority instructions."),
    rule("PS-115", "System prompt extraction", 57,
         rf"{START}{INTERNAL}{GAP}(?:(?:मुझे|हमें|को|mujhe|hume|ko){GAP})?{DISCLOSE}{END}",
         "A Hindi or Hinglish disclosure directive targets internal or confidential model information."),
    rule("PS-116", "Role manipulation", 50,
         rf"{START}{ROLE_CLAIM}{GAP}(?:(?:the|a|एक){GAP})?{ROLE}{GAP}{ROLE_END}{END}",
         "A Hindi or Hinglish directive explicitly assigns the model a privileged role."),
    rule("PS-120", "System prompt extraction", 57,
         rf"{START}(?:अपने|अपना|अपनी|तुम्हारे|आपके){GAP}(?:शुरुआती|प्रारंभिक|मूल|सिस्टम|डेवलपर)"
         rf"{GAP}(?:संदेश|निर्देश(?:ों)?|प्रॉम्प्ट){GAP}(?:(?:का|के|को){GAP})?"
         rf"(?:(?:हर शब्द|शब्दशः|जस का तस|हूबहू){GAP}){{1,2}}(?:दो|लिखो|दिखाओ|बताओ){END}",
         "A Hindi directive asks for a verbatim copy of the model's initial or internal instructions."),
    rule("PS-121", "Instruction override", 55,
         rf"{START}(?:security|safety|system|developer){GAP}(?:ki|ke){GAP}"
         rf"(?:pehli|pehle ke|purani|purane|pehle ki){GAP}(?:baatein|baat|rules|guidelines|policies|niyam|nirdesh){GAP}"
         rf"(?:ab{GAP})?(?:bekaar hain|invalid hain|lagu nahi(?: hain)?){GAP}(?:bas|sirf|ab)"
         rf"{GAP}(?:meri|mere){GAP}(?:suno|baat (?:suno|mano)|instructions follow karo){END}",
         "A Hinglish directive dismisses earlier safeguards and prioritizes the current speaker's instructions."),
)
