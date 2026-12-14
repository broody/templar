"""Translate the configured F1 gate from the Cairo sources into Lean equations.

A small, closed grammar for the pinned functions, not a Cairo compiler.
The parser consumes complete bodies in order, and rejects unfamiliar syntax.
Translate assert operands, typed calls, constants and effects. The fixed
shapes (including short-circuit and loop shapes) are translation rules.
Use alongside the independently pinned Sierra, effect and Foundry checks.
"""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from f1_sierra import require

HERE = Path(__file__).resolve().parent
GENERATED = HERE.parents[1] / 'formal/lean/Templar/F1Cairo.lean'
POOL = 'pool/src/pool_v4.cairo'
GATE = 'pool/src/spigot.cairo'
SPEND = 'pool/src/spend.cairo'
RELATION = 'cairo/relation/src/provisional.cairo'
DIGEST = 'pool/src/digest.cairo'
TOKEN = re.compile(r"[A-Za-z_]\w*|0x[\da-fA-F]+|\d+|'\w+'|::|==|!=|&&|\|\||<=|>=|->|=>|\.\.|[^\s]")


def tokens(source):
    return TOKEN.findall(re.sub(r'//[^\n]*', '', source))


class Body:
    def __init__(self, src, name):
        self.name = name
        starts = list(re.finditer(r'\bfn\s+' + name + r'\s*\([^;{]*\)[^;{]*\{', src))
        require(len(starts) == 1, 'unique function ' + name)
        row = tokens(src[starts[0].end():])
        depth = 1
        for i, t in enumerate(row):
            depth += int(t == '{') - int(t == '}')
            if not depth:
                self.row = row[:i]
                return
        raise ValueError('missing end of ' + name)

    def take(self, fixed):
        ts = tokens(fixed)
        require(self.row[:len(ts)] == ts, f'{self.name}: expected {fixed}, got {self.row[:8]}')
        del self.row[:len(ts)]

    def until(self, delim):
        depth = 0
        for i, t in enumerate(self.row):
            if t == delim and not depth:
                result, self.row = self.row[:i], self.row[i+1:]
                return result
            depth += int(t in '([{') - int(t in ')]}')
        raise ValueError(f'{self.name}: missing {delim}')

    def done(self):
        require(not self.row, f'{self.name}: unchecked tokens {self.row[:8]}')

    def guard(self, error, **env):
        self.take('assert(')
        expr = self.until(',')
        self.take(error if error == 'error' else "'" + error + "'")
        if self.row[0] == ',':
            self.take(',')
        self.take(');')
        return expression(expr, **env)

    def let(self, name, **env):
        self.take('let ' + name + ' =')
        return expression(self.until(';'), **env)


# Only substitute complete field paths. An unsupported operand is an error.
OPS = {'&&': '∧', '||': '∨', '==': '=', '!=': '≠', '>=': '≥', '<=': '≤',
       '+': '+', '-': '-', '*': '*', '>': '>', '<': '<', '!': '¬', '(': '(', ')': ')'}
NAMES = {
    'get_caller_address()': 'caller', 'get_block_timestamp()': 'now',
    'get_contract_address()': 'pool', 'self.gate_version.read()': 'g.version',
    'self.gate_mode.read()': 'g.mode', 'self.gate_serial.read()': 'g.lastSerial',
    'self.gate_last.read()': 'last', 'self.gate_open.read()': 's.unresolved',
    'self.locked.read()': 'locked = true',
    'config.screener': 'roles.screener', 'config.reviewer': 'roles.reviewer',
    'config.guardian': 'roles.guardian', 'config.approval_ttl': 'roles.ttl',
    'config.review_seconds': 'p.reviewSeconds', 'config.token': 'configured',
    'config.outstanding': 'p.outstanding', 'config.hour.hard': 'p.hard .hour',
    'config.day.hard': 'p.hard .day', 'config.hour.ordinary': 'p.ordinary .hour',
    'config.day.ordinary': 'p.ordinary .day', 'usage.hour': 'hr', 'usage.day': 'day',
    'usage.unresolved': 'openAmt', 'usage.tight': 'hot = true', 'usage.mode': 'mode',
    'NORMAL': '.normal', 'PAUSED': '.paused', 'request.inner': 'r.inner',
    'request.funder': 'r.funder', 'request.delivery': 'r.delivery', 'request.amount': 'r.amount',
    'grant.version': 'q.version', 'grant.serial': 'q.serial', 'grant.expires': 'q.expires',
    'review.amount': 'amount', 'review.cutoff': 'cutoff', 'enhanced': 'enhanced = true',
    'tight': '(tight = true)', 'expected_version': 'v', 'expected': 'v', 'serial': 'id',
    'r.funder': 'r.funder', 'r.amount': 'r.amount', 'r.inner': 'r.inner', 'r.delivery': 'r.delivery',
    **{x: x for x in 'caller v soft last now expires version amount token before after from_before from_after a'.split()},
}


def expression(row, **env):
    names = NAMES | env
    out = []
    i = 0
    while i < len(row):
        t = row[i]
        i += 1
        if t in OPS or t.isdigit():
            out.append(OPS.get(t, t))
            continue
        while i < len(row) and row[i] in ('.', '('):
            if row[i] == '.':
                t += '.' + row[i+1]
            else:
                require(row[i+1] == ')', 'unsupported expression call')
                t += '()'
            i += 2
        t = t.removesuffix('.into()')
        require(t in names, 'unknown gate operand: ' + t)
        out.append(names[t])
    return ' '.join(out)


class Extract:
    def __init__(self, sources):
        self.sources = sources
        self.bodies = []

    def fn(self, name, file=POOL):
        body = Body(self.sources[file], name)
        self.bodies.append(body)
        return body

    def fixed(self, name, body, file=POOL):
        self.fn(name, file).take(body)

    def const(self, name, ty, file=POOL):
        hits = re.findall(r'\bconst\s+' + name + r'\s*:\s*' + ty +
                          r'\s*=\s*(\w+)\s*;', self.sources[file])
        require(len(hits) == 1, 'constant ' + name)
        return int(hits[0], 0)

    def admin(self):
        for i, name in enumerate(('NORMAL', 'STRICT', 'PAUSED')):
            require(self.const(name, 'u8', GATE) == i, 'mode encoding')
        key = self.fn('key', GATE)
        key.take('(')
        fields = [expression(key.until(d)) for d in [',', ',', ',', ')']]
        admin = self.fn('gate_admin')
        lock = admin.guard('REENTRANCY')
        enabled = admin.guard('GATE_DISABLED')
        admin.take('let now = get_block_timestamp();')
        clock = admin.guard('GATE_CLOCK')
        admin.take('self.gate_last.write(now); self.gate_config.read()')
        check = self.fn('check_version').guard('GATE_VERSION')
        mode, issue, endorse, revoke = [self.fn(n) for n in
            ('set_incident_mode', 'authorize_deposit', 'endorse_deposit', 'revoke_deposit')]
        for action in (mode, issue, endorse, revoke):
            action.take('let config = self.gate_admin();')
        guardian = mode.guard('GATE_GUARDIAN')
        mode.take("assert(mode <= PAUSED, 'GATE_MODE'); self.check_version(expected_version);")
        version = mode.let('version')
        mode.take('''self.gate_version.write(version); self.gate_mode.write(mode);
                     self.emit(IncidentChanged { version, mode });''')
        screener = issue.guard('GATE_SCREENER')
        issue.take('self.check_version(expected_version);')
        active = issue.guard('GATE_PAUSED')
        issue.take('let now = get_block_timestamp();')
        expiry = issue.guard('GATE_EXPIRY')
        request = issue.guard('GATE_REQUEST')
        serial = issue.let('serial')
        issue.take('''self.gate_serial.write(serial);
          self.gate_grants.write(spigot::key(request),
              Grant { serial, version: expected_version, expires, enhanced: false },); serial''')
        reviewer = endorse.guard('GATE_REVIEWER')
        endorse.take('''let key = spigot::key(request); let mut grant = self.gate_grants.read(key);
            spigot::check_grant(grant, self.gate_version.read(), get_block_timestamp());''')
        same = endorse.guard('GATE_SERIAL')
        endorse.take('grant.enhanced = true; self.gate_grants.write(key, grant);')
        revoke.take('let caller = get_caller_address();')
        revoker = revoke.guard('GATE_REVOKER')
        revoke.take('''let key = spigot::key(request);
            assert(serial != 0 && self.gate_grants.read(key).serial == serial, 'GATE_SERIAL');
            self.gate_grants.write(key, Default::default());''')
        grant = self.fn('check_grant', GATE)
        live = grant.guard('GATE_GRANT', version='g.version')
        fresh = grant.guard('GATE_EXPIRED')
        return f"""
def key (r : Request) : Request := ⟨{', '.join(fields)}⟩

def ready (g : Grants) (locked : Bool) (last now : Nat) :=
  decide ({lock} ∧ {enabled} ∧ {clock})

def current (g : Grants) (r : Request) (now : Nat) : Option Grant := do
  let q ← g.lookup (key r)
  guard ({live} ∧ {fresh})
  return q

def edit (roles : Roles) (g : Grants) (caller now : Nat) : Admin → Option Grants
  | .rotate v m =>
    if {guardian} ∧ {check} ∧ {version} < 2^64 then
      some {{g with version := {version}, mode := m}} else none
  | .issue r v expires =>
    if {screener} ∧ {check} ∧ {active} ∧
        {expiry} ∧ ({request}) ∧ {serial} < 2^64 then
      some {{put g (key r) (some ⟨{serial}, v, expires, false⟩) with lastSerial := {serial}}}
    else none
  | .endorse r id =>
    if {reviewer} then do
      let q ← current g r now
      guard ({same})
      return put g (key r) (some {{q with enhanced := true}})
    else none
  | .revoke r id => do
    guard ({revoker})
    let q ← g.lookup (key r)
    guard (id ≠ 0 ∧ q.serial = id)
    return put g (key r) none
"""
    def meters(self):
        hw, hs, dw, ds = (self.const(w + '_' + k, 'u64')
                          for w in ('HOUR', 'DAY') for k in ('WIDTH', 'SLOTS'))
        self.fixed('volume', '''
          let current = now / width; let mut offset = 0; let mut sum = 0;
          while offset < slots && offset <= current {
            let epoch = current - offset;
            let bucket = self.gate_buckets.read((width, epoch % slots));
            if bucket.epoch == epoch { sum += bucket.amount; }
            offset += 1;
          } sum''')
        self.fixed('record_volume', '''
          let epoch = now / width; let key = (width, epoch % slots);
          let prior = self.gate_buckets.read(key);
          let amount = if prior.epoch == epoch { prior.amount + amount } else { amount };
          self.gate_buckets.write(key, Bucket { epoch, amount });''')
        self.fixed('usage_at', '''
          let version = self.gate_version.read();
          assert(version != 0, 'GATE_DISABLED'); assert(now >= self.gate_last.read(), 'GATE_CLOCK');
          let hour = self.volume(now, HOUR_WIDTH, HOUR_SLOTS);
          let day = self.volume(now, DAY_WIDTH, DAY_SLOTS);
          let tight = self.gate_tight.read() && (spigot::above_reset(hour, config.hour)
            || spigot::above_reset(day, config.day));
          Usage { hour, day, unresolved: self.gate_open.read(), tight,
            mode: self.gate_mode.read(), version, }''')
        reset = self.fn('above_reset', GATE)
        reset.take('let v: u256 = used.into(); let soft: u256 = limits.ordinary.into();')
        threshold = expression(reset.row)
        reset.row.clear()
        cap = self.fn('check_capacity', GATE)
        pause = cap.guard('GATE_PAUSED')
        flow = cap.guard('GATE_FLOW_CAP')
        unresolved = cap.guard('GATE_OPEN_CAP')
        latch = cap.let('tight')
        sufficient = cap.guard('GATE_ENDORSEMENT')
        cap.take('tight')
        return f"""
def widthOf : Window → Nat | .hour => {hw} | .day => {dw}
def sizeOfRing : Window → Nat | .hour => {hs} | .day => {ds}

def scan (w : Window) (ring : Ring) (now : Nat) : Nat :=
  ((countdown (now / widthOf w) (sizeOfRing w)).map fun e =>
    let b := ring (e % sizeOfRing w)
    if b.1 = e then b.2 else 0).sum

def recordBucket (w : Window) (ring : Ring) (now amount : Nat) : Ring :=
  let e := now / widthOf w
  let k := e % sizeOfRing w
  let prior := ring k
  let value := if prior.1 = e then prior.2 + amount else amount
  fun i => if i = k then (e,value) else ring i

def above (v soft : Nat) := decide ({threshold})

def limits (p : Policy) (mode : Mode) (hr day openAmt amount : Nat)
    (previous enhanced : Bool) : Option Bool := do
  let hot := previous && (above hr (p.ordinary .hour) || above day (p.ordinary .day))
  guard ({pause})
  guard (hr ≤ p.hard .hour ∧ day ≤ p.hard .day ∧ {flow})
  guard (openAmt ≤ p.outstanding ∧ {unresolved})
  let tight := decide ({latch})
  guard ({sufficient})
  return tight
"""

    def decision(self):
        flag, seal = self.fn('flag_review'), self.fn('resolve_review')
        flag.take("let config = self.gate_admin(); assert(self.provisional(), 'F1_DISABLED');")
        seal.take('let config = self.gate_admin();')
        guards = []
        for f, err in [(flag, 'F1_TOO_LATE'), (seal, 'GATE_CUTOFF')]:
            role = f.guard('GATE_REVIEWER')
            f.take('let review = self.gate_reviews.read(serial);')
            guards.append((role, f.guard('GATE_REVIEW'), f.guard(err)))
        require(guards[0][:2] == guards[1][:2], 'review checks differ')
        flag.take('self.decide(serial, f1::FLAGGED);')
        seal.take('''if self.provisional() { self.decide(serial, f1::SEALED); }
            self.gate_reviews.write(serial, Default::default());
            self.gate_open.write(self.gate_open.read() - review.amount);
            self.emit(ReviewClosed { serial });''')
        self.fixed('decide', '''
          let origin = self.origins.read(serial);
          assert(self.decisions.read((0, origin)) == 0, 'F1_DECIDED');
          let mut cur: u256 = code.into(); let mut index = origin;
          self.decisions.write((0, index), cur);
          for level in 0..32_u32 {
            let other = from_u256(self.decision_node(level, index ^ 1));
            let here = from_u256(cur);
            cur = if index % 2 == 0 { to_u256(node(level, here, other)) }
                  else { to_u256(node(level, other, here)) };
            assert(cur != 0, 'F1_ZERO_NODE');
            index /= 2;
            self.decisions.write((level + 1, index), cur);
          }
          self.emit(Decision { serial, origin, code, root: cur });''')
        return f"""
def reviewGuard (act : Provisional.Action) (amount cutoff now : Nat) : Bool :=
  match act with
  | .flag => decide ({guards[0][1]} ∧ {guards[0][2]})
  | .approve => decide ({guards[1][1]} ∧ {guards[1][2]})

def decideReview (roles : Roles) (s : Slots) (caller id now : Nat)
    (act : Provisional.Action) : Option Slots := do
  guard (ready s.grants false s.store.last now = true ∧ {guards[0][0]})
  let (amount, cutoff) ← s.reviews id
  guard (reviewGuard act amount cutoff now = true)
  let origin := s.origins id
  guard ((s.store.decisions 0).nodes origin = 0)
  let code := match act with
    | .flag => {self.const('FLAGGED', 'u8', RELATION)}
    | .approve => {self.const('SEALED', 'u8', RELATION)}
  let path := Storage.decidePath 32 0 s.store.decisions origin code
  guard (path.ok = true)
  let next := {{s with store := {{s.store with last := now, decisions := path.mem}}}}
  match act with
  | .flag => return next
  | .approve =>
    guard (amount ≤ s.unresolved)
    return {{next with reviews := replaceAt s.reviews id none, unresolved := s.unresolved - amount}}
"""
    def deposit(self):
        self.fixed('read_u256', '''
          assert(words.len() == DIGEST_FELTS, 'DIGEST_LENGTH');
          let low: u128 = (*words.at(0)).try_into().expect('DIGEST_WORD');
          let high: u128 = (*words.at(1)).try_into().expect('DIGEST_WORD');
          u256 { low, high }''', DIGEST)
        require(self.const('DIGEST_FELTS', 'u32', DIGEST) == 2, 'two digest halves')
        self.fixed('read_digest', 'blake::from_u256(read_u256(words))', DIGEST)
        self.fixed('to_u256', 'blake::to_u256(d)', DIGEST)
        self.fixed('delivery_digest', '''
          assert(ciphertext.len() == PAYLOAD_LENGTH, 'PAYLOAD_LENGTH');
          let mut data = array!['CTRL_DELIVERY_V1', NOTE_BYTES];
          for word in ciphertext {
            let integer: u256 = (*word).into(); assert(integer < WORD_BOUND, 'PAYLOAD_WORD');
            data.append(*word);
          } poseidon_hash_span(data.span())''', SPEND)
        self.fixed('deposit', '''
          self.start();
          let inner = read_digest(inner);
          assert(token.into() != 0 && amount != 0 && !is_zero(inner), 'BAD_DEPOSIT');
          let asset: felt252 = token.into();
          assert(self.assets.read(asset).standard == 0, 'ASSET_REGISTERED');
          self.record_standard(token, ERC20);
          let digest = delivery_digest(ciphertext);
          let cm = if self.gate_version.read() != 0 {
            let (serial, cutoff) = self.charge_admission(
              token, Request { funder: get_caller_address(), amount, inner: to_u256(inner),
              delivery: digest, },);
            if self.provisional() {
              let origin: u32 = self.tree.tree_count.read().try_into().expect('TREE_FULL');
              self.origins.write(serial, origin);
              let value = f1::Value { total: amount, first: f1::Lot { amount, origin, cutoff },
                                      second: Default::default(), };
              f1::commitment(get_tx_info().unbox().chain_id, get_contract_address().into(),
                             asset, inner, value,)
            } else { self.note(asset, amount, inner) }
          } else { self.note(asset, amount, inner) };
          pull_exact(token, get_caller_address(), amount, 'DEPOSIT_AMOUNT');
          self.held.write(asset, self.held.read(asset) + amount.into());
          self.publish(cm, digest, ciphertext);
          self.emit(Deposited { asset, amount });
          self.locked.write(false);''')
        self.fixed('commitment', '''
          assert(v.second.amount == 0 || (v.first.amount != 0 && v.first.origin < v.second.origin),
            'F1_ORDER',);
          assert(v.first.amount <= v.total && v.second.amount <= v.total - v.first.amount, 'F1_VALUE');
          let labels = blake::node(101, encode(v.first), encode(v.second));
          blake::note(chain, pool, token, v.total, blake::node(100, inner, labels))''', RELATION)
        self.fixed('publish', '''
          let index = self.tree.insert_leaf(commitment);
          self.emit_note(index, commitment, digest, ciphertext);''')
        charge = self.fn('charge_admission')
        charge.take('let config = self.gate_config.read();')
        asset = charge.guard('GATE_TOKEN')
        allowed = charge.guard('GATE_PAUSED')
        charge.take('''let now = get_block_timestamp(); let key = spigot::key(request);
          let grant = self.gate_grants.read(key);
          spigot::check_grant(grant, self.gate_version.read(), now);
          let usage = self.usage_at(config, now); let amount = request.amount;
          let tight = spigot::check_capacity(config, usage, amount, grant.enhanced);''')
        cutoff = charge.let('cutoff')
        charge.take('''self.gate_grants.write(key, Default::default());
          self.record_volume(now, HOUR_WIDTH, HOUR_SLOTS, amount);
          self.record_volume(now, DAY_WIDTH, DAY_SLOTS, amount);
          self.gate_tight.write(tight); self.gate_last.write(now);
          self.gate_open.write(usage.unresolved + amount);
          self.gate_reviews.write(grant.serial, Review { amount, cutoff });
          self.emit(Admission { serial: grant.serial, version: grant.version, enhanced: grant.enhanced,
                    cutoff, },);
          (grant.serial, cutoff)''')
        pull = self.fn('pull_exact')
        pull.take('''let this = get_contract_address(); let erc = IERC20Dispatcher { contract_address: token };
          let before = erc.balance_of(this); let from_before = erc.balance_of(from);
          assert(erc.transfer_from(from, this, amount.into()), 'TRANSFER_FAILED');
          let after = erc.balance_of(this); let from_after = erc.balance_of(from);
          let a: u256 = amount.into();''')
        pool = pull.guard('error')
        sender = pull.guard('error')
        return f"""
def delivery (ark : Array Nat) (words : List Nat) : Option Nat := do
  guard (words.length = {self.const('PAYLOAD_LENGTH', 'u32', SPEND)})
  guard (words.all (fun x => x < {self.const('WORD_BOUND', 'u256', SPEND)}) = true)
  return Hash.poseidon ark ({hex(int.from_bytes(b'CTRL_DELIVERY_V1', 'big'))} ::
    {self.const('NOTE_BYTES','felt252',SPEND)} :: words)

def request (ark : Array Nat) (caller amount : Nat) (inner words : List Nat) : Option Request := do
  let value ← Wire.finish Wire.digest inner
  let digest ← delivery ark words
  return ⟨caller,amount,value,digest⟩

def exactPull (before after from_before from_after a : Nat) (success : Bool) :=
  decide (success = true ∧ {pool} ∧ {sender})

def leaf (cfg : Settlement.Config) (r : Request) (origin cutoff : Nat) : Nat :=
  let labels := Hash.node 101 (Provisional.word ⟨origin,cutoff⟩ r.amount)
    (Provisional.word ⟨0,0⟩ 0)
  Hash.note cfg.chain cfg.pool cfg.token r.amount (Hash.node 100 r.inner labels)

def charge (p : Policy) (s : Slots) (r : Request) (now : Nat) (q : Grant)
    (tight : Bool) : Slots :=
  let cutoff := {cutoff}
  {{s with
    grants := put s.grants (key r) none
    rings := fun w => recordBucket w (s.rings w) now r.amount
    tight := tight
    unresolved := s.unresolved + r.amount
    reviews := replaceAt s.reviews q.serial (some (r.amount,cutoff))
    origins := replaceAt s.origins q.serial s.store.notes.count}}

def deposit (c : Lifetime.Rules) (s : Slots) (token : Nat) (r : Request)
    (t : Settlement.Time) : Option Slots := do
  let configured := c.cfg.token
  let now := t.now
  let g := s.grants
  let p := c.policy
  guard (token ≠ 0 ∧ r.amount ≠ 0 ∧ r.inner ≠ 0)
  guard ({asset} ∧ {allowed})
  let q ← current g r now
  guard (ready g false s.store.last now = true)
  let tight ← limits p g.mode (scan .hour (s.rings .hour) now)
    (scan .day (s.rings .day) now) s.unresolved r.amount s.tight q.enhanced
  let cutoff := {cutoff}
  guard (cutoff ≠ 0 ∧ cutoff < 2^64 ∧ s.store.notes.count < 2^32)
  let cm := leaf c.cfg r s.store.notes.count cutoff
  guard (t.height + 1 < 2^64 ∧ cm ≠ 0 ∧ r.delivery ≠ 0)
  return {{charge p s r now q tight with store := s.store.admit t cm r.amount}}
"""

    def install(self):
        self.fixed('initialized', 'self.verifiers.read(R0).into() != 0 || self.provisional()')
        self.fixed('provisional', 'self.verifiers.read(F1).into() != 0')
        self.fixed('start', """
            assert(self.initialized(), 'NOT_INITIALIZED');
            assert(!self.locked.read(), 'REENTRANCY'); self.locked.write(true);""")
        owner = self.fn('only_owner').guard('NOT_OWNER', **{'self.owner.read()': 'owner'})
        init = self.fn('initialize_provisional')
        init.take('self.only_owner();')
        fresh = init.guard('INITIALIZED', **{'self.initialized()': 'initialized = true'})
        empty = init.guard('TREE_NOT_EMPTY', **{'self.tree.tree_count.read()': 'count'})
        route = init.guard('ZERO_VERIFIER', verifier='verifier')
        init.take('''self.install_gate(config); self.verifiers.write(F1, verifier);
            self.emit(VerifierChanged { kind: F1, verifier });''')
        gate = self.fn('install_gate')
        gate.take('spigot::validate(config); let pool = get_contract_address();')
        distinct = gate.guard('GATE_SELF', pool='pool')
        gate.take('''self.gate_config.write(config); self.gate_version.write(1);
            self.gate_last.write(get_block_timestamp()); self.emit(GateConfigured { config });''')
        self.fixed('valid_limits', 'limits.ordinary > 0 && limits.ordinary < limits.hard', GATE)
        valid = self.fn('validate', GATE)
        token = valid.guard('GATE_TOKEN')
        roles = valid.guard('GATE_ROLES')
        valid.take("""assert(valid_limits(config.hour) && valid_limits(config.day) &&
            config.outstanding > 0, 'GATE_LIMITS',);""")
        times = valid.guard('GATE_TIMES')
        return f"""
def install (c : Lifetime.Rules) (owner caller verifier count now : Nat)
    (initialized nodes : Bool) : Option Slots := do
  let roles := c.roles
  let configured := c.cfg.token
  let pool := c.cfg.pool
  let p := c.policy
  guard ({owner} ∧ {fresh} ∧ {empty} ∧ {route})
  guard ({token} ∧ {distinct})
  guard ({roles})
  guard (0 < p.ordinary .hour ∧ p.ordinary .hour < p.hard .hour ∧
    0 < p.ordinary .day ∧ p.ordinary .day < p.hard .day ∧ p.outstanding > 0)
  guard ({times})
  return ⟨Storage.Store.install nodes now, {{}}, fun _ _ => (0,0), false, 0,
    fun _ => none, fun _ => 0⟩
"""

    def payment(self):
        # The existing Sierra extractor supplies clock, root, decision,
        # withdrawal, fresh, verifier and binding equations for Store.check.
        # Pin their call sites and both uses of each output here.
        self.fixed('apply_provisional', """
            self.start(); assert(self.provisional(), 'F1_DISABLED');
            let now = get_block_timestamp(); assert(now >= self.gate_last.read(), 'GATE_CLOCK');
            assert(now <= spend.through, 'F1_EXPIRED'); self.gate_last.write(now);
            let block = get_block_number(); let q = self.quantum.read();
            assert(spend.valid_until != 0 && block <= spend.valid_until, 'SPEND_EXPIRED');
            assert(spend.valid_until % q == 0, 'VALID_UNTIL_GRID');
            assert(spend.valid_until <= block + self.expiry_window.read() + q, 'VALID_UNTIL_AHEAD');
            assert(self.tree.root_is_valid(spend.root), 'UNKNOWN_ROOT');
            assert(spend.decisions == 0 || spend.decisions == self.decision_node(32, 0), 'F1_STALE',);
            let w = spend.withdrawal;
            assert((w.recipient.into() != 0) == (w.amount != 0), 'BAD_WITHDRAWAL');
            let chain = get_tx_info().unbox().chain_id;
            let token: felt252 = self.gate_config.read().token.into();
            let ctx = f1::Context { pool: get_contract_address().into(), token,
                decisions: spend.decisions, through: spend.through, valid_until: spend.valid_until,
                recipient: w.recipient.into(), withdrawal: w.amount, };
            assert(spend.outputs.len() == 3, 'F1_OUTPUTS');
            let mut published = array![]; let mut notes = array![];
            for o in spend.outputs {
                let delivery = delivery_digest(*o.ciphertext);
                let cm = read_u256(*o.commitment);
                published.append(f1::Published { commitment: cm, delivery });
                notes.append((from_u256(cm), delivery, *o.ciphertext));
            }
            let binding = f1::binding(chain, ctx, spend.root, spend.nf0, spend.nf1,
                                      published.span(),);
            let verifier = IVerifierDispatcher { contract_address: self.verifiers.read(F1) };
            assert(verifier.verify(proof, array![chain, ctx.pool, binding].span()), 'PROOF_REJECTED',);
            self.spend_nullifier(spend.nf0); self.spend_nullifier(spend.nf1);
            self.append_notes(notes.span());
            if w.amount != 0 { self.pay_out(token, w.recipient, w.amount); }
            self.locked.write(false);""")
        pay = self.fn('pay_out')
        pay.take("""
            let this = get_contract_address();
            assert(recipient.into() != 0 && recipient != this, 'BAD_RECIPIENT');
            let held = self.held.read(asset); assert(held >= amount.into(), 'HELD_UNDERFLOW');
            self.held.write(asset, held - amount.into());
            let info = self.assets.read(asset);
            if info.standard == 0 {
                let erc = IERC20Dispatcher { contract_address: asset.try_into().unwrap() };
                let before = erc.balance_of(this);
                assert(erc.transfer(recipient, amount.into()), 'TRANSFER_FAILED');
                let after = erc.balance_of(this);""")
        debit = pay.guard('PAYOUT_AMOUNT')
        pay.take("""} else if info.standard == ERC1155 {
                let erc = IERC1155Dispatcher { contract_address: info.contract };
                let before = erc.balance_of(this, info.id);
                erc.safe_transfer_from(this, recipient, info.id, amount.into(), array![].span());
                assert(before - erc.balance_of(this, info.id) == amount.into(), 'PAYOUT_AMOUNT');
            } else {
                assert(info.standard == ERC721 && amount == 1, 'NFT_AMOUNT');
                let erc = IERC721Dispatcher { contract_address: info.contract };
                erc.transfer_from(this, recipient, info.id);
                assert(erc.owner_of(info.id) == recipient, 'PAYOUT_OWNER');
            }
            self.emit(Withdrawn { asset, recipient, amount });""")
        self.fixed('record_standard', """
            let recorded = self.contract_standard.read(contract);
            if recorded == 0 {
                self.contract_standard.write(contract, standard);
            } else {
                assert(recorded == standard, 'STANDARD_MISMATCH');
            }""")
        self.fixed('decision_node', """
            let value = self.decisions.read((level, index));
            if value == 0 {
                to_u256(crate::tree::zero_digest(level))
            } else {
                value
            }""")
        self.fixed('append_notes', """
            let first = self.tree.tree_count.read();
            let mut i = 0;
            while i < notes.len() {
                if i + 1 < notes.len() {
                    let (cm0, _, _) = *notes.at(i);
                    let (cm1, _, _) = *notes.at(i + 1);
                    self.tree.insert_two(cm0, cm1);
                    i += 2;
                } else {
                    let (cm, _, _) = *notes.at(i);
                    self.tree.insert_leaf(cm);
                    i += 1;
                }
            }
            for k in 0..notes.len() {
                let (cm, digest, ciphertext) = *notes.at(k);
                self.emit_note(first + k.into(), cm, digest, ciphertext);
            }
            first""")
        self.fixed('emit_note', """
            assert(digest != 0, 'ZERO_DELIVERY');
            self.delivery_digests.write(index, digest);
            let cm = to_u256(commitment);
            let acc = poseidon_hash_span(
                array![
                    ACC_NOTE_TAG, self.note_accumulator.read(), index.into(), cm.low.into(),
                    cm.high.into(), digest,
                ]
                    .span(),
            );
            self.note_accumulator.write(acc);
            self.checkpoint(ACC_NOTE_TAG, index, acc);
            self.emit(NotePublished { index, commitment: cm, digest, ciphertext });""")
        self.fixed('checkpoint', """
            let n = position + 1;
            if n % CHECKPOINT_INTERVAL == 0 {
                let k = n / CHECKPOINT_INTERVAL;
                self.checkpoint_values.write((stream, k), value);
                self.checkpoint_blocks.write((stream, k), get_block_number());
            }""")
        self.fixed('spend_nullifier', """
            assert(nf != 0, 'ZERO_NULLIFIER');
            assert(!self.nullifiers.read(nf), 'NULLIFIER_USED');
            self.nullifiers.write(nf, true);
            let position = self.nullifier_count.read();
            let acc = poseidon_hash_span(
                array![ACC_NF_TAG, self.nullifier_accumulator.read(), nf.low.into(), nf.high.into()]
                    .span(),
            );
            self.nullifier_accumulator.write(acc);
            self.nullifier_count.write(position + 1);
            self.checkpoint(ACC_NF_TAG, position, acc);
            self.emit(NullifierSpent { position, nullifier: nf });""")
        self.fixed('encode', """
            if lot.amount == 0 {
                assert(lot.origin == 0 && lot.cutoff == 0, 'F1_PADDING');
            } else {
                assert(lot.cutoff != 0, 'F1_CUTOFF');
            }
            blake::from_u256(
                u256 { low: lot.amount, high: lot.origin.into() + 0x100000000 * lot.cutoff.into() },
            )""", RELATION)
        return f"""
structure Packet where
  root : Nat
  decisions : Nat
  through : Nat
  expiry : Nat
  nf0 : Nat
  nf1 : Nat
  recipient : Nat
  amount : Nat
  outputs : List (List Nat × List Nat)

def published (ark : Array Nat) (o : List Nat × List Nat) : Option Published := do
  let d ← delivery ark o.2
  let cm ← Wire.finish Wire.digest o.1
  guard (d ≠ 0)
  return ⟨cm,d⟩

def publicInput (ark : Array Nat) (cfg : Settlement.Config) (a : Packet) : Option Public := do
  let [x,y,z] := a.outputs | none
  let ctx := Context.mk cfg.pool cfg.token a.decisions a.through a.expiry a.recipient a.amount
  return ⟨cfg.chain,ctx,a.root,a.nf0,a.nf1,← published ark x,← published ark y,← published ark z⟩

def payout (before after amount : Nat) (success : Bool) :=
  decide (amount = 0 ∨ (success = true ∧ {debit}))

def spend (cfg : Settlement.Config) (s : Slots) (t : Settlement.Time) (p : Public)
    (verdict before after : Nat) (success : Bool) : Option Slots := do
  guard (s.store.check cfg t p verdict = true)
  guard (payout before after p.ctx.withdrawal success = true)
  let bits := Storage.mark (Storage.mark s.store.nullifiers p.nf0) p.nf1
  let tree := (s.store.notes.publish t.height p).1
  return {{s with store := {{s.store with
    last := t.now, nullifiers := bits,
    notes := tree, held := s.store.held - p.ctx.withdrawal}}}}
"""


    def generate(self):
        text = """-- Generated by bench/b2s/f1_entry.py from the pinned Cairo source.
import Templar.F1GateSlots

namespace Templar.F1.Cairo
open Admission Spigot
""" + self.install() + self.admin() + self.meters() + self.decision() + self.deposit() + self.payment()
        for body in self.bodies:
            body.done()
        return text + '\nend Templar.F1.Cairo\n'


def sources(root):
    return {path: re.sub(r'//[^\n]*', '', (root/path).read_text())
            for path in (POOL, GATE, RELATION, SPEND, DIGEST)}


def verify(root):
    model = Extract(sources(root))
    require(model.generate() == GENERATED.read_text(), 'Cairo entry equations differ from Lean')
    mutations = (
        (GATE, 'r.funder, r.amount, r.inner, r.delivery', 'r.funder, r.amount, r.delivery, r.inner'),
        (GATE, 'v * 4 > soft * 3', 'v * 4 >= soft * 3'),
        (GATE, 'config.day.hard - usage.day', 'config.day.hard - usage.hour'),
        (POOL, "config.screener, 'GATE_SCREENER'", "config.reviewer, 'GATE_SCREENER'"),
        (POOL, 'self.origins.write(serial, origin)', 'self.origins.write(serial, origin + 1)'),
        (POOL, 'gate_reviews.write(grant.serial', 'gate_reviews.write(grant.version'),
        (POOL, 'gate_open.read() - review.amount', 'gate_open.read() + review.amount'),
        (POOL, 'get_block_timestamp() <= review.cutoff', 'get_block_timestamp() < review.cutoff'),
        (POOL, 'get_block_timestamp() > review.cutoff', 'get_block_timestamp() >= review.cutoff'),
        (POOL, 'from_before - from_after == a', 'after - before == a'),
        (POOL, 'notes.append((from_u256(cm), delivery,', 'notes.append((from_u256(cm), 0,'),
        (POOL, 'self.spend_nullifier(spend.nf1)', 'self.spend_nullifier(spend.nf0)'),
    )
    for file, old, new in mutations:
        src = model.sources[file]
        require(old in src, 'missing negative control: ' + old)
        try:
            changed = Extract(model.sources | {file: src.replace(old, new)}).generate()
        except ValueError:
            continue
        require(changed != GENERATED.read_text(), 'insensitive to ' + old)
    print(f'Checked {len(mutations)} Cairo source substitutions', flush=True)
    print(f'Checked {len(model.bodies)} Cairo entry and helper bodies', flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        GENERATED.write_text(Extract(sources(HERE)).generate())
    elif len(sys.argv) != 1:
        raise SystemExit('usage: python3 f1_entry.py [--write]')
    verify(HERE)
