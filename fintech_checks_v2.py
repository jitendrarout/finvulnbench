"""FinTech-aware static checks (rule pack v2: FT07 limited to response contexts) for Python web APIs (Flask-style).

These rules target business-logic weaknesses that generic SAST tools do not model:
money handling, payment idempotency, balance races, object-level authorization,
amount validation, cardholder-data leakage, mass assignment, rate limiting on
credential/OTP endpoints, timing-unsafe secret comparison and hard-coded keys.

Usage: python fintech_checks.py <file-or-dir> ...   -> JSON findings on stdout
"""
import ast, json, os, re, sys

MONEY = re.compile(r"(amount|balance|fee|price|total|payout|fare|charge|principal|interest)", re.I)
PAYMENT_ROUTE = re.compile(r"(pay|payment|transfer|charge|payout|withdraw|disburse|remit|send)", re.I)
CRED_ROUTE = re.compile(r"(otp|pin|login|signin|sign-in|verify|token|auth|password)", re.I)
SENSITIVE_KEY = re.compile(r"^(cvv|cvc|cvv2|pin|pin_hash|password|password_hash|card_number|pan|bvn|nin|ssn|otp|secret|private_key)$", re.I)
CARD_FIELD = {"number", "cvv", "cvc", "expiry", "exp", "pan", "pin"}
SECRET_NAME = re.compile(r"(secret|api_key|apikey|access_key|private_key|token|password|passwd)", re.I)
KEY_FORMAT = re.compile(r"^(sk|pk|rk)_(live|test)_[0-9A-Za-z]{8,}|^FLWSECK|^AKIA[0-9A-Z]{16}$|^xox[bpas]-|^ghp_[0-9A-Za-z]{20,}")
SECRET_CMP = re.compile(r"(signature|^sig$|hmac|digest|^mac$|otp|token|secret|pin)", re.I)
OWNER_REF = re.compile(r"(g\.user|current_user|request\.user|owner|user_id|g\.merchant)", re.I)


def src(node):
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def uses_request(node):
    return any(isinstance(n, ast.Name) and n.id in ("request", "body", "data", "payload")
               for n in ast.walk(node))


def route_info(fn):
    """Return (path, methods) if fn is decorated with @*.route/get/post/..."""
    for d in fn.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
            attr = d.func.attr
            if attr in ("route", "get", "post", "put", "patch", "delete", "api_route"):
                path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) else ""
                methods = {attr.upper()} if attr != "route" and attr != "api_route" else {"GET"}
                for kw in d.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                        methods = {e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant)}
                return path, methods
    return None


class Checker:
    def __init__(self, path, text):
        self.path, self.text, self.findings = path, text, []
        self.tree = ast.parse(text)

    def add(self, rule, cwe, node, sev, msg, fix):
        self.findings.append(dict(tool="fintech", rule=rule, cwe=[cwe], file=self.path,
                                  line=getattr(node, "lineno", 0), severity=sev,
                                  message=msg, remediation=fix))

    RESPONSE_CALLS = {"jsonify", "Response", "JsonResponse", "make_response", "dumps"}

    def _parents(self):
        if not hasattr(self, "_par"):
            self._par = {}
            for p in ast.walk(self.tree):
                for c in ast.iter_child_nodes(p):
                    self._par[c] = p
        return self._par

    def _is_response_call(self, node):
        if not isinstance(node, ast.Call):
            return False
        f = node.func
        name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
        return name in self.RESPONSE_CALLS

    def in_response_context(self, d):
        """True if dict d is returned, passed to a response builder, or assigned to a
        name that is later returned / passed to a response builder (v2 of FT07)."""
        par = self._parents()
        node, p = d, par.get(d)
        while p is not None and not isinstance(p, ast.stmt):
            if self._is_response_call(p):
                return True
            node, p = p, par.get(p)
        if isinstance(p, ast.Return):
            return True
        if isinstance(p, ast.Assign) and len(p.targets) == 1 and isinstance(p.targets[0], ast.Name):
            nm = p.targets[0].id
            fn = p
            while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = par.get(fn)
            scope = fn if fn is not None else self.tree
            for x in ast.walk(scope):
                if isinstance(x, ast.Return) and x.value is not None and any(
                        isinstance(y, ast.Name) and y.id == nm for y in ast.walk(x.value)):
                    return True
                if self._is_response_call(x) and any(
                        isinstance(y, ast.Name) and y.id == nm for a in x.args for y in ast.walk(a)):
                    return True
        return False

    def run(self):
        self.module_checks()
        for fn in ast.walk(self.tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function_checks(fn)
        return self.findings

    # ---------- module-level ----------
    def module_checks(self):
        for n in ast.walk(self.tree):
            # FT11 hard-coded credential
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                for t in n.targets:
                    name = ""
                    if isinstance(t, ast.Name):
                        name = t.id
                    elif isinstance(t, ast.Attribute):
                        name = t.attr
                    elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                        name = str(t.slice.value)
                    val = n.value.value
                    if (name and SECRET_NAME.search(name) and val) or KEY_FORMAT.search(val):
                        self.add("FT11-hardcoded-credential", 798, n, "HIGH",
                                 f"Hard-coded credential assigned to '{name or 'literal'}'",
                                 "Load secrets from a vault or environment; rotate the exposed key.")
            # FT01 float on money values
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "float" and n.args:
                a = src(n.args[0])
                if MONEY.search(a) or uses_request(n.args[0]):
                    self.add("FT01-float-money", 681, n, "MEDIUM",
                             "Monetary value converted to binary float",
                             "Use decimal.Decimal (or integer minor units) and explicit rounding.")
            # FT08 mass assignment via **request data
            if isinstance(n, ast.Call):
                for kw in n.keywords:
                    if kw.arg is None and uses_request(kw.value):
                        self.add("FT08-mass-assignment", 915, n, "HIGH",
                                 "Model constructed from unfiltered request body (**kwargs)",
                                 "Bind only an explicit allow-list of fields.")
            # FT06 sensitive data in logs
            if isinstance(n, ast.Call) and self.is_log_call(n):
                for arg in list(n.args) + [k.value for k in n.keywords]:
                    if self.has_sensitive(arg):
                        self.add("FT06-sensitive-log", 532, n, "HIGH",
                                 "Cardholder/credential data written to logs",
                                 "Log only masked values (e.g., last 4 digits) or tokens.")
                        break
            # FT07 sensitive fields returned in response (v2: response context + non-literal value)
            if isinstance(n, ast.Dict) and self.in_response_context(n):
                bad = [k.value for k, v in zip(n.keys, n.values)
                       if isinstance(k, ast.Constant) and isinstance(k.value, str)
                       and SENSITIVE_KEY.match(k.value) and not isinstance(v, ast.Constant)]
                if bad:
                    self.add("FT07-data-exposure", 213, n, "HIGH",
                             f"Sensitive fields exposed in object: {', '.join(bad)}",
                             "Return a minimal DTO; mask or omit secrets and identifiers.")
            # FT10 timing-unsafe secret comparison
            if isinstance(n, ast.Compare) and any(isinstance(o, (ast.Eq, ast.NotEq)) for o in n.ops):
                sides = [n.left] + list(n.comparators)
                if not any(isinstance(s, ast.Constant) for s in sides):
                    for s in sides:
                        nm = s.id if isinstance(s, ast.Name) else (s.attr if isinstance(s, ast.Attribute) else "")
                        if nm and SECRET_CMP.search(nm):
                            self.add("FT10-timing-unsafe-compare", 208, n, "MEDIUM",
                                     f"Secret value '{nm}' compared with ==",
                                     "Use hmac.compare_digest for signatures, tokens and OTPs.")
                            break

    def is_log_call(self, call):
        f = call.func
        if isinstance(f, ast.Name) and f.id == "print":
            return True
        if isinstance(f, ast.Attribute) and f.attr in ("debug", "info", "warning", "warn", "error", "exception", "critical", "log"):
            base = src(f.value).lower()
            return "log" in base
        return False

    def has_sensitive(self, node):
        masked = set()
        for s in ast.walk(node):
            # a sliced value (e.g. card["number"][-4:]) is treated as masked
            if isinstance(s, ast.Subscript) and isinstance(s.slice, ast.Slice):
                masked |= {id(x) for x in ast.walk(s.value)}
        for s in ast.walk(node):
            if id(s) in masked:
                continue
            if isinstance(s, ast.Subscript):
                if isinstance(s.slice, ast.Slice):
                    continue
                key = s.slice.value if isinstance(s.slice, ast.Constant) else None
                container = src(s.value).lower()
                if isinstance(key, str) and (SENSITIVE_KEY.match(key) or ("card" in container and key.lower() in CARD_FIELD)):
                    # ignore if this subscript is itself sliced (masked)
                    return True
            if isinstance(s, ast.Name) and SENSITIVE_KEY.match(s.id):
                return True
            if isinstance(s, ast.Attribute) and SENSITIVE_KEY.match(s.attr):
                return True
        return False

    # ---------- function-level ----------
    def function_checks(self, fn):
        body_src = src(fn)
        ri = route_info(fn)

        # FT03 balance race: read-modify-write on balance without row lock / atomic update
        for n in ast.walk(fn):
            if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Attribute) and "balance" in n.target.attr.lower():
                if not re.search(r"with_for_update|select_for_update|FOR UPDATE|\.update\(", body_src):
                    self.add("FT03-balance-race", 362, n, "HIGH",
                             "Balance read-modify-write without row lock or atomic update",
                             "Use SELECT ... FOR UPDATE inside a transaction or a conditional atomic UPDATE.")
                break

        # FT08 mass assignment via setattr loop over request data
        for n in ast.walk(fn):
            if isinstance(n, ast.For) and isinstance(n.iter, ast.Call) and uses_request(n.iter):
                for c in ast.walk(n):
                    if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "setattr":
                        guarded = any(isinstance(i, ast.If) and c in list(ast.walk(i)) for i in ast.walk(n))
                        if not guarded:
                            self.add("FT08-mass-assignment", 915, c, "HIGH",
                                     "Arbitrary request fields copied onto model with setattr",
                                     "Iterate over an allow-list of editable fields.")
                        break

        # FT05 amount validation: amount taken from request, never range-checked
        assigned = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                nm = n.targets[0].id
                if re.search(r"amount", nm, re.I) and uses_request(n.value):
                    assigned.setdefault(nm, n)
        for nm, node in assigned.items():
            compared = any(isinstance(c, ast.Compare) and any(isinstance(x, ast.Name) and x.id == nm for x in ast.walk(c))
                           for c in ast.walk(fn))
            if not compared:
                self.add("FT05-amount-unvalidated", 1284, node, "HIGH",
                         f"'{nm}' from request used without sign/range check",
                         "Reject non-positive, over-limit and over-precise amounts before use.")

        if not ri:
            return
        path, methods = ri

        # FT02 idempotency on state-changing payment endpoints
        if methods & {"POST", "PUT"} and (PAYMENT_ROUTE.search(path) or PAYMENT_ROUTE.search(fn.name)):
            if not re.search(r"idempot", body_src, re.I) and not CRED_ROUTE.search(path):
                self.add("FT02-missing-idempotency", 837, fn, "MEDIUM",
                         "Payment-creating endpoint has no idempotency key handling",
                         "Require an Idempotency-Key header and replay the stored response for duplicates.")

        # FT04 BOLA: object fetched by client-supplied id without ownership check
        params = re.findall(r"<(?:\w+:)?(\w+)>", path)
        id_params = [p for p in params if re.search(r"(id|account|wallet|card|user|customer|txn)", p, re.I)]
        if id_params:
            fetched = any(isinstance(c, ast.Call) and any(isinstance(a, ast.Name) and a.id in id_params
                                                           for a in list(c.args) + [k.value for k in c.keywords])
                          for c in ast.walk(fn))
            owner_checked = any(isinstance(c, ast.Compare) and OWNER_REF.search(src(c)) for c in ast.walk(fn)) \
                or re.search(r"owner_id\s*=|user_id\s*=|filter_by\([^)]*(owner|user)", body_src)
            if fetched and not owner_checked:
                self.add("FT04-bola", 639, fn, "HIGH",
                         f"Object fetched by client-supplied '{id_params[0]}' without ownership check",
                         "Scope the query to the authenticated principal or compare owner_id.")

        # FT09 rate limiting on credential / OTP endpoints
        if CRED_ROUTE.search(path) and methods & {"POST", "PUT"}:
            if not any("limit" in src(d).lower() or "throttle" in src(d).lower() for d in fn.decorator_list):
                self.add("FT09-no-rate-limit", 307, fn, "MEDIUM",
                         "Credential/OTP endpoint has no rate-limiting decorator",
                         "Apply per-identity and per-IP rate limits with lockout.")


def scan(paths):
    out = []
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, fs in os.walk(p):
                files += [os.path.join(root, f) for f in fs if f.endswith(".py")]
        else:
            files.append(p)
    for f in sorted(files):
        try:
            out += Checker(f, open(f).read()).run()
        except SyntaxError:
            pass
    return out


if __name__ == "__main__":
    print(json.dumps(scan(sys.argv[1:]), indent=1))
