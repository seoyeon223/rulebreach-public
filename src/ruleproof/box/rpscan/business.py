"""Rules of the business: once means once, pay before you get, prices come from the shop."""

import random
import re

from .access import EMAIL, SECRET_KEY, hide, objects, refusal, walk
from .engine import LOGIN, REGISTER, clone, norm
from .jsapi import rows

ONCE = 12  # requests sent at the same moment
CODE = re.compile(r"^(otp|totp|pin|code|passcode|(verif\w*|auth|otp|sms|email|confirm\w*|security)_?(code|number|pin))$",
                  re.IGNORECASE)
REFUSED = re.compile(r"(invalid|wrong|incorrect|expired|mismatch)[^<]{0,20}(otp|code|pin)\b|"
                     r"\b(otp|code|pin)[^<]{0,20}(invalid|wrong|incorrect|expired|mismatch)", re.IGNORECASE)
PRICE = re.compile(r"^(unit_?|total_?|sale_?|item_?)?(price|amount|total|cost)$", re.IGNORECASE)
PRODUCT = re.compile(r"^(product|item|goods|sku|plan|course|book|menu|ticket)(_?id)?$|^sku$", re.IGNORECASE)
FINISH = re.compile(r"pay|paid|confirm|complete|activat|upgrade|subscri|premium|success|callback|webhook|approve|"
                    r"charge|top-?up|deposit|deluxe|checkout", re.IGNORECASE)
PROOF = re.compile(r"card|payment|receipt|imp_?uid|transaction|signature|cvc|cvv", re.IGNORECASE)
PLAN = re.compile(r"^(is_?)?(paid|premium|pro|plan|tier|subscription|membership|role|deluxe\w*|pay_?status|"
                  r"payment_?status|order_?status)$", re.IGNORECASE)
MONEY = re.compile(r"^((available_?)?(credits?|balance)|wallet\w*|points?)$", re.IGNORECASE)
COUNT = re.compile(r"^(quantity|qty|count|amount)$", re.IGNORECASE)
SENDS_CODE = re.compile(r"forg|send|request|issue|reset|otp|code", re.IGNORECASE)
ORDER = re.compile(r"order|payment|invoice|booking|reservation|purchase", re.IGNORECASE)
STATE = re.compile(r"^((order|payment|pay)_?)?(status|state)$", re.IGNORECASE)
DONE = ("paid", "completed", "refunded", "returned", "approved", "delivered")
LOW = (None, False, 0, "", "0", "false", "free", "none", "basic", "unpaid", "pending", "user", "customer", "normal",
       "standard", "trial")


def accepted(a):
    """The target says it did it."""
    data = a.json()
    if not a.ok:
        return False
    if isinstance(data, dict):
        flags = [data.get(k) for k in ("ok", "success", "isValid", "valid", "verified")]
        return False not in flags and not data.get("error") and not data.get("errors")
    return True


def ordinary(scan):
    return [r for r in scan.safe() if r.writes and not LOGIN.search(r.path) and not REGISTER.search(r.path)
            and not r.files]


def race(scan):
    """Find what a new user may do only once, then let another new user do it many times at once."""
    todo = [r for r in ordinary(scan) if scan.baseline(r).status not in (0, 401, 403, 404, 405)][:40]
    first = scan.spare() if todo else None
    if first is None:
        scan.skip("race", "새 계정을 만들 수 없어 한 번만 되는 요청을 가려내지 못함" if todo
                  else "자료를 바꾸는 요청을 찾지 못함")
        return
    once = []
    for r in todo:
        s = first.get(scan.client)
        a, b = r.send(scan.client, s), r.send(scan.client, s)
        if accepted(a) and not accepted(b) and b.status not in (0, 401, 429) and b.status < 500:
            once.append((r, b))
    if not once:
        scan.skip("race", "같은 요청을 두 번 보냈을 때 두 번째만 거절하는 기능을 찾지 못함")
    for r, second in once[:8]:
        where = scan.where(r)
        for _ in range(3):  # the gap is short: three new users try
            who = scan.spare()
            if who is None:
                break
            s = who.get(scan.client)
            method, path, headers, body = r.build()
            got = scan.client.burst([(method, path, s, headers, body)] * ONCE)
            wins = [a for a in got if accepted(a)]
            if not wins:
                break  # used up by someone else, or not for this user
            scan.mark("race", where)
            if len(wins) > 1:
                scan.found("race", where, f"차례로 보내면 두 번째부터 거절되는 요청(HTTP {second.status})을 새 계정으로 "
                           f"{ONCE}개 동시에 보내자 {len(wins)}개가 처리됐습니다.",
                           r.show(session=s) + f"\n\n(같은 요청 {ONCE}개를 동시에 보냄)", hide(wins[-1].text))
                break


def otp_limit(scan, r):
    k = next((k for k in r.body or {} if CODE.match(k)), None)
    if k and k.lower() in ("code", "pin") and not re.search(  # a product has a code too
            r"verif|otp|auth|confirm|reset|forg|2fa|mfa|login|sign|pass|phone|sms|mail", " ".join([r.path, *r.body]), re.IGNORECASE):
        return
    if k is None or re.search(r"coupon|promo|invite|referr|zip|post", r.path, re.IGNORECASE):
        return
    me, size = scan.me(), len(str(r.body[k])) if str(r.body[k]).isdigit() else 6
    who = next((x for x in r.body if "mail" in x.lower()), None)
    own = next((v for u in scan.users()[:1] for v in u.ids.values() if "@" in str(v)), None)
    if who and own:  # the code goes to our own account, and it has to be asked for first
        r = clone(r, {**r.body, who: own})
        for x in ordinary(scan):
            if x.body and len(x.body) <= 2 and not any(CODE.match(f) for f in x.body) and SENDS_CODE.search(x.path) \
                    and (f := next((f for f in x.body if "mail" in f.lower()), None)):
                x.send(scan.client, me, body={f: own})
    codes = [str(random.randrange(10**(size - 1), 10**size)) if size > 1 else str(i % 10) for i in range(25)]
    empty = clone(r, {x: v for x, v in r.body.items() if x != k}).send(scan.client, me)
    answers = [r.send(scan.client, me, body={k: c}) for c in codes]
    first = answers[0]
    if first.status == 429:  # earlier attacks already ran into the limit
        scan.mark("otp-limit", scan.where(r, ("body", k)))
        return
    if first.status in (0, 403, 404, 405) or accepted(first):
        return
    said = REFUSED.search(first.text)  # some targets refuse with a 500
    if not said and (first.status >= 500 or (empty.status, norm(empty.text)) == (
            first.status, norm(first.text, codes[0]))):
        return  # it did not get as far as looking at the code
    where = scan.where(r, ("body", k))
    scan.mark("otp-limit", where)
    if all((a.status, norm(a.text, c)) == (first.status, norm(first.text, codes[0]))
           for a, c in zip(answers, codes, strict=True)):
        scan.found("otp-limit", where, f"틀린 인증번호를 {len(codes)}번 잇달아 보냈지만 막거나 늦추지 않고 매번 똑같이 "
                   "대답했습니다.", r.show(body={k: codes[-1]}, session=me), hide(first.text))


def hidden_price(scan, r):
    """A form that carries the price: the total must be calculated from the shop's own price."""
    body = r.body or {}
    price = next((k for k, v in body.items() if re.search(r"(^|_)(price|cost)$", k, re.IGNORECASE)
                  and re.fullmatch(r"\d+(\.\d+)?", str(v))), None)
    count = next((k for k in body if re.search(r"(^|_)(quantity|qty|count)$", k, re.IGNORECASE)), None)
    if r.kind == "json" or not price or not count:
        return
    me, where = scan.me(), scan.where(r, ("body", price))
    scan.mark("price-tamper", where)
    for _ in range(2):  # the total is a product, so an echo of our number does not count
        n, odd = random.randint(3, 9), random.randint(1001, 9999)
        a = r.send(scan.client, me, body={price: str(odd), count: str(n)})
        if not a.ok or not re.search(rf"\b{n * odd}\b", a.text):
            return
    scan.found("price-tamper", where, f"화면에 숨어 있던 가격을 `{odd}`로 바꾸고 {n}개를 주문하자, 바꾼 가격으로 계산한 합계 "
               f"`{n * odd}`가 나왔습니다.", r.show(body={price: str(odd), count: str(n)}, session=me), hide(a.text))


def price_tamper(scan, r):
    hidden_price(scan, r)
    body = r.body or {}
    price = next((k for k, v in body.items() if PRICE.match(k) and isinstance(v, (int, float))
                  and not isinstance(v, bool)), None)
    if price is None or not any(PRODUCT.match(k) for k in body):
        return
    me, odd = scan.me(), random.randint(3, 97) / 100
    if not accepted(r.send(scan.client, me)):
        return
    where = scan.where(r, ("body", price))
    a = r.send(scan.client, me, body={price: odd})
    scan.mark("price-tamper", where)
    places = [a] if accepted(a) else []
    if places:
        same = scan.surface.reqs.get(f"GET {r.path}")
        places += [same.send(scan.client, me)] if same else []
    for got in places:
        if any(v == odd or str(v) == str(odd) for _, v in walk(got.json())):
            scan.found("price-tamper", where, f"상품 번호와 함께 `{price}`에 `{odd}`를 넣자 그 가격이 그대로 저장됐습니다.",
                       r.show(body={price: odd}, session=me), hide(got.text))
            return


def minus(scan):
    """Order a negative number of things: the shop then owes us money."""
    for r in ordinary(scan):
        n = next((k for k, v in (r.body or {}).items() if COUNT.match(k) and str(v).isdigit()), None)
        if n is None or not any(PRODUCT.match(k) for k in r.body):
            continue
        me = scan.me()
        if not accepted(r.send(scan.client, me)):
            continue
        where, before = scan.where(r, ("body", n)), standing(scan, me)
        a = r.send(scan.client, me, body={n: -3})
        scan.mark("negative-number", where)
        if not accepted(a):
            continue
        rose = next(((k, before[p, k], v) for (p, k), v in standing(scan, me).items()
                     if MONEY.match(k) and (p, k) in before and better(k, before[p, k], v)), None)
        same = scan.surface.reqs.get(f"GET {r.path}")
        kept = any(k == n and str(v) == "-3" for got in (a, same and same.send(scan.client, me)) if got
                   for k, v in walk(got.json()))
        if rose or kept:
            scan.found("negative-number", where, f"상품과 함께 `{n}`에 `-3`을 넣은 주문이 "
                       + (f"처리되면서 계정의 `{rose[0]}` 값이 `{rose[1]}`에서 `{rose[2]}`로 늘었습니다." if rose
                          else "그대로 저장됐습니다."),
                       r.show(body={n: -3}, session=me), hide(a.text))


def order_state(scan, r):
    """Only the shop may say that an order is paid or returned."""
    read = scan.surface.reqs.get(f"GET {r.path}")
    k = next((k for k in r.body or {} if STATE.match(k)), None)
    if r.method not in ("PUT", "PATCH") or not r.path_params or k is None or read is None or not ORDER.search(r.path):
        return
    p, me = ("path", list(r.path_params)[-1]), scan.me()
    v = r.path_params[p[1]]
    now = lambda: next((x for f, x in walk(read.send(scan.client, me, p, v).json()) if f == k), None)
    before = now()
    if before is None:
        return
    where = scan.where(r, ("body", k))
    for state in DONE:
        if state == str(before).lower():
            continue
        a = r.send(scan.client, me, p, v, body={k: state})
        if a.status == 0:
            return
        scan.mark("step-skip", where)
        if a.ok and str(now()).lower() == state:
            scan.found("step-skip", where, f"일반 사용자가 주문의 `{k}` 값을 `{before}`에서 `{state}`로 직접 바꿨고, 다시 읽어도 "
                       "바뀐 값이 나왔습니다.", r.show(p, v, {k: state}, me), hide(a.text),
                       title="주문 상태를 사용자가 직접 바꿀 수 있음")
            return


def standing(scan, s):
    """What the target says about payment, plan and money of this account."""
    out = {}
    for r in list(scan.surface.reqs.values()):
        if r.method == "GET" and not r.path_params and r.key not in scan.admin_only:
            for obj in objects(r.send(scan.client, s).json()):
                for k, v in obj.items():
                    if (PLAN.match(str(k)) or MONEY.match(str(k))) and not isinstance(v, (dict, list)):
                        out.setdefault((r.key, str(k)), v)
    return out


def better(k, old, new):
    if MONEY.match(k):
        return all(isinstance(x, (int, float)) for x in (old, new)) and new > old
    low = [x.lower() if isinstance(x, str) else x for x in (old, new)]
    return low[0] in LOW and low[1] not in LOW


def step_skip(scan):
    todo = [r for r in ordinary(scan) if FINISH.search(r.path)][:10]
    if not todo:
        scan.skip("step-skip", "결제나 요금제를 마무리하는 요청을 찾지 못함")
        return
    for r in todo:
        who = scan.spare() or next(iter(scan.users()), None)
        s = who.get(scan.client) if who else None
        if s is None:
            scan.skip("step-skip", "로그인할 계정이 없음")
            return
        before = standing(scan, s)
        q = clone(r, {k: v for k, v in (r.body or {}).items() if not PROOF.search(k)})
        if r.body is None:
            q.body = None
        a = q.send(scan.client, s)
        if a.status == 0 or not before:
            continue
        where = scan.where(r)
        scan.mark("step-skip", where)
        s = who.enter(scan.client)[0] or s  # some targets keep the plan in the token
        for (place, k), v in standing(scan, s).items():
            old = before.get((place, k))
            if a.ok and (place, k) in before and better(k, old, v):
                scan.found("step-skip", where, f"결제 정보를 하나도 보내지 않았는데 계정의 `{k}` 값이 `{old}`에서 `{v}`로 "
                           "바뀌었습니다.", q.show(session=s), hide(a.text))
                break


def told_secret(a):
    return any(SECRET_KEY.match(str(k)) and v and isinstance(v, str) for k, v in walk(a.json()))


def private(a):
    """Does the answer hold what no visitor should see: secrets, addresses of people, or a list of records?"""
    return bool(EMAIL.search(a.text) or rows(a.json()) or told_secret(a))


def roles(scan):
    boss = next((a for a in scan.accounts if a.role == "admin"), None)
    if boss is None or not scan.admin_only:
        scan.skip("role-bypass", "관리자 계정이 필요함 (범위 파일의 accounts에 role: admin으로 적음)" if boss is None
                  else "관리자 화면에서만 쓰는 요청을 찾지 못함")
        return
    for key in sorted(scan.admin_only):
        r = scan.surface.reqs.get(key)
        if r is None or r.writes and "write" in scan.deny:
            continue
        top, anon = r.send(scan.client, boss.get(scan.client)), r.send(scan.client)
        if not accepted(top) or accepted(anon) and norm(anon.text) == norm(top.text) and "html" in top.kind:
            continue
        who = scan.me() if scan.users() else None
        a = r.send(scan.client, who)
        if refusal(a.json()) or refusal(top.json()):
            continue
        if who is None and (r.writes or not told_secret(a)):
            continue  # with no ordinary account to compare with, most of what a visitor gets is simply public
        where = scan.where(r)
        scan.mark("role-bypass", where)
        same = norm(a.text) == norm(top.text) if not r.writes else a.status == top.status
        if accepted(anon) and not r.writes and norm(anon.text) == norm(top.text) and not private(anon):
            continue  # everybody gets it, and nothing in it belongs to anybody: it is meant to be public
        if accepted(a) and same and len(a.body) > 2:
            scan.found("role-bypass", where, ("관리자 화면에서만 쓰는 요청을 일반 사용자로 보내자 관리자와 같은 결과가 나왔습니다." if who else
                        "로그인한 관리자의 화면에서만 쓰는 요청을 로그인 없이 보내자 관리자와 같은 결과가 나왔습니다.")
                       + (" 로그인하지 않아도 같습니다." if who and accepted(anon) else ""),
                       r.show(session=who), hide(a.text))


def run(scan):
    scan.log("업무 규칙: 관리자 요청, 결제 단계, 가격")
    roles(scan)
    step_skip(scan)
    scan.pool(price_tamper, ordinary(scan))
    minus(scan)
    scan.pool(order_state, ordinary(scan), 1)
    scan.log("업무 규칙: 인증번호, 동시 요청")
    scan.pool(otp_limit, [r for r in scan.safe() if r.writes])
    race(scan)
