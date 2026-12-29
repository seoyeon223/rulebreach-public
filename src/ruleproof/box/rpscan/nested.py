"""Records inside records: /projects/{project}/tasks/{task}. A program may ask whether the project is ours and
forget to ask whether the task belongs to that project. Two accounts make their own, then one asks for the other's."""

import re
import secrets

from .access import LIMIT, hide, objects
from .engine import LOGIN, REGISTER, clone
from .surface import DANGER, FILLED

TEXT = re.compile(r"title|name|text|content|comment|description|body|message|label|subject|summary|note|value", re.IGNORECASE)
IDS = ("id", "uuid", "_id", "identifier", "slug", "key")


def places(path):
    """[(name, the collection it is in)] for every value in the address."""
    parts = path.strip("/").split("/")
    return [(s[1:-1], parts[i - 1].lower()) for i, s in enumerate(parts) if i and re.fullmatch(r"\{[^}]+\}", s)]


def fits(name, made):
    """project_id, projectId: the project we made."""
    base = re.sub(r"_?(id|uuid)$", "", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()).rstrip("_")
    return next((v for k, v in made.items() if base and base in (k, k[:-1], re.sub(r"ies$", "y", k))), None)


def filled(r, made, mark, how):
    """HOW much of the body to send: "words", "ids" with them, or "all"."""
    out = {}
    for k, v in (r.body or {}).items():
        if k in r.renew:
            continue
        if how != "words" and not isinstance(v, (list, dict)) and (own := fits(k, made)) is not None:
            out[k] = own
        elif isinstance(v, str) and TEXT.search(k):
            out[k] = mark
        elif how == "all":
            out[k] = mark if v == FILLED else v
    return out


def at(r, made, account=None):
    """R with the values of MADE in its address. None if one of them was never made."""
    q = clone(r, r.body)
    for name, place in places(r.path):
        if place not in made:
            return None
        q.path_params[name] = made[place]
    return q


def makers(reqs):
    holds = {place for r in reqs for _, place in places(r.path)}
    items = {re.sub(r"\{[^}]+\}", "{}", r.path.rstrip("/")) for r in reqs}
    out = []
    for r in reqs:
        last = r.path.rstrip("/").rsplit("/", 1)[-1]
        if r.method not in ("POST", "PUT") or r.files or last.lower() not in holds or LOGIN.search(r.path) \
                or REGISTER.search(r.path) or DANGER.search(r.path):
            continue
        plain = re.sub(r"\{[^}]+\}", "{}", r.path.rstrip("/"))
        out.append((len(places(r.path)), plain + "/{}" not in items, r.method, r.path, last.lower(), r))
    return [(last, r) for *_, last, r in sorted(out, key=lambda x: x[:4])]


def make(scan, account, ways):
    """What ACCOUNT gets when it makes one of everything -> {collection: id}, the words in them"""
    made, marks, s = {}, set(), account.get(scan.client)
    for _ in range(4):  # what a task needs may come after it in the list
        before = len(made)
        for last, r in ways:
            q = at(r, made)
            if last in made or q is None:
                continue
            for how in ("ids", "words", "all"):
                mark = "rpn" + secrets.token_hex(5)
                q.body = filled(r, made, mark, how)
                a = q.send(scan.client, s)
                found = [o for o in objects(a.json()) if any(o.get(k) for k in IDS)] if a.ok else []
                if found:
                    best = next((o for o in found if mark in map(str, o.values())), found[0])
                    made[last] = next(best[k] for k in IDS if best.get(k))
                    marks.add(mark)
                    break
        if len(made) == before:
            break
    return made, marks


def mixes(r, theirs, mine):
    """The other's record inside ours; then everything of the other's."""
    names = places(r.path)
    out = []
    if len(names) > 1 and all(p in mine for _, p in names[:-1]) and any(mine[p] != theirs[p] for _, p in names[:-1]):
        out.append({**{p: mine[p] for _, p in names[:-1]}, names[-1][1]: theirs[names[-1][1]]})
    return [*out, theirs]


def run(scan):
    users = scan.users()
    reqs = [r for r in scan.surface.reqs.values() if not DANGER.search(r.path)]
    ways = makers(reqs)
    if len(users) < 2 or "write" in scan.deny or not ways:
        return
    a, b = users[:2]
    his, words = make(scan, a, ways)
    hers, _ = make(scan, b, ways)
    if not his:
        return
    scan.surface.notes.append("두 계정으로 자료를 하나씩 만들어 서로 바꿔 요청함: " + ", ".join(list(his)[:12]))
    # what everybody is shown anyway is shared on purpose
    for r in [r for r in reqs if r.method == "GET" and not r.path_params]:
        text = clone(r, r.body, {k: 100 if LIMIT.match(k) else v for k, v in r.query.items()}).send(
            scan.client, b.get(scan.client)).text
        words -= {w for w in words if w in text}
    scan.pool(read, [(r, his, hers, words) for r in reqs if r.method == "GET" and places(r.path)
                     and all(p in his for _, p in places(r.path))])
    ends = [r for r in reqs if r.path.rstrip("/").endswith("}") and all(p in his for _, p in places(r.path))]
    for r in ends:
        if r.method in ("PUT", "PATCH", "POST"):
            change(scan, r, his, hers, words)


def told(answer, words):
    return answer.ok and any(w in answer.text for w in words)


def read(scan, r, his, hers, words):
    a, b = scan.users()[:2]
    where = scan.where(r, ("path", places(r.path)[-1][0]))
    own = at(r, his).send(scan.client, a.get(scan.client))
    if not told(own, words):
        return
    scan.mark("idor-read", where)
    for mix in mixes(r, his, hers):
        q = at(r, mix)
        got = q.send(scan.client, b.get(scan.client))
        if told(got, words) and not told(q.send(scan.client, None), words):
            scan.found("idor-read", where, f"{a.name}이(가) 만든 자료를 {b.name}(으)로 로그인해 요청하자 그 내용이 나왔습니다."
                       + inside(mix, his), q.show(session=b.session), hide(got.text))
            return


def inside(mix, his):
    return " 주소 앞쪽에는 자기 자료의 번호를, 마지막에만 다른 사람의 번호를 넣었습니다." if mix is not his else ""


def item(scan, r):
    """The request that shows what R changes."""
    shape = re.sub(r"\{[^}]+\}", "{}", r.path)
    return next((x for x in scan.surface.reqs.values() if x.method == "GET" and re.sub(r"\{[^}]+\}", "{}", x.path) == shape), None)


def change(scan, r, his, hers, words):
    a, b = scan.users()[:2]
    show, where = item(scan, r), scan.where(r, ("path", places(r.path)[-1][0]))
    if show is None or not told(at(show, his).send(scan.client, a.get(scan.client)), words):
        return
    scan.mark("idor-write", where)
    for mix in mixes(r, his, hers):
        for how in ("ids", "words", "all"):
            mark = "rpw" + secrets.token_hex(5)
            q = at(r, mix)
            q.body = filled(r, mix, mark, how)
            if not q.body:
                return
            q.send(scan.client, b.get(scan.client))
            after = at(show, his).send(scan.client, a.get(scan.client))
            if after.ok and mark in after.text:
                words.add(mark)
                scan.found("idor-write", where, f"{b.name}(으)로 로그인해 {a.name}이(가) 만든 자료를 바꾸자, {a.name}이(가) 볼 때 바뀐 "
                           f"값 `{mark}`이 나왔습니다." + inside(mix, his), q.show(session=b.session), hide(after.text))
                return
