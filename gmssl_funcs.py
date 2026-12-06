"""مولّد تلقائياً — مكتبة gmssl لـ APL.

مكتبة gmssl للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية gmssl، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

GMSSL_FUNCS = {
    "جمسل_سم_2_كريبت_SM_2": "gmssl.sm2.CryptSM2",
    "جمسل_سم_2_كريبت_SM_2_ديكريبت": "gmssl.sm2.CryptSM2.decrypt",
    "جمسل_سم_2_كريبت_SM_2_سيجن": "gmssl.sm2.CryptSM2.sign",
    "جمسل_سم_2_كريبت_SM_2_سيجن_ويث_سم_3": "gmssl.sm2.CryptSM2.sign_with_sm3",
    "جمسل_سم_2_كريبت_SM_2_فيريفي": "gmssl.sm2.CryptSM2.verify",
    "جمسل_سم_2_كريبت_SM_2_فيريفي_ويث_سم_3": "gmssl.sm2.CryptSM2.verify_with_sm3",
    "جمسل_سم_2_كريبت_SM_2_ينكريبت": "gmssl.sm2.CryptSM2.encrypt",
    "جمسل_سم_3_سم_3_ب_0": "gmssl.sm3.sm3_p_0",
    "جمسل_سم_3_سم_3_ب_1": "gmssl.sm3.sm3_p_1",
    "جمسل_سم_3_سم_3_ج_ج": "gmssl.sm3.sm3_gg_j",
    "جمسل_سم_3_سم_3_ف_ج": "gmssl.sm3.sm3_ff_j",
    "جمسل_سم_3_سم_3_كدف": "gmssl.sm3.sm3_kdf",
    "جمسل_سم_3_سم_3_كف": "gmssl.sm3.sm3_cf",
    "جمسل_سم_3_سم_3_هاش": "gmssl.sm3.sm3_hash",
    "جمسل_سم_4_كريبت_SM_4": "gmssl.sm4.CryptSM4",
    "جمسل_سم_4_كريبت_SM_4_ضبط_مفتاح": "gmssl.sm4.CryptSM4.set_key",
    "جمسل_سم_4_كريبت_SM_4_كريبت_كبك": "gmssl.sm4.CryptSM4.crypt_cbc",
    "جمسل_سم_4_كريبت_SM_4_كريبت_يكب": "gmssl.sm4.CryptSM4.crypt_ecb",
    "جمسل_سم_4_كريبت_SM_4_واحد_راوند": "gmssl.sm4.CryptSM4.one_round",
}

GMSSL_CONSTS = {
    "جمسل_سم_4_PKCS7": "gmssl.sm4.PKCS7",
    "جمسل_سم_4_SM4_ديكريبت": "gmssl.sm4.SM4_DECRYPT",
    "جمسل_سم_4_SM4_ينكريبت": "gmssl.sm4.SM4_ENCRYPT",
    "جمسل_سم_4_ZERO": "gmssl.sm4.ZERO",
}

IMPORT_MODULES = ['gmssl', 'gmssl.sm2', 'gmssl.sm3', 'gmssl.sm4']
IMPORT_CHECK = r"(?<![\w.])(?:gmssl)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

GMSSL_HELP = [
    "# gmssl - مكتبة gmssl للغة APL",
]

_GMSSL_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _gmssl_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in GMSSL_CONSTS:
        return GMSSL_CONSTS[word]
    if word in GMSSL_FUNCS:
        return GMSSL_FUNCS[word] + (open_paren or "")
    return match.group(0)


def GMSSL_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _GMSSL_TOKEN.sub(_gmssl_replace, text)
