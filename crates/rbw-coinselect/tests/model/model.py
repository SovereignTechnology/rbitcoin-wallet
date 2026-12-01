#!/usr/bin/env python3
"""A second transcription of Core's coin selection, to hold rbw-coinselect against: `model.py > cases.txt`.

The four algorithms follow core:src/wallet/coinselection.cpp line by line, with its names. FastRandomContext and ChaCha20
follow core:src/random.h and core:src/crypto/chacha20.cpp. What is below "libstdc++" does what GCC 14's std::shuffle,
std::sort and std::priority_queue do. It is written for this purpose and was not compared with a compiled Core. Every case
is made from the numbers of a context seeded with the algorithm and the number of the case, so cases.txt holds outcomes
only; tests/suite/model.rs makes the same cases. Standard library only.
"""

import struct

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF
CHANGE_LOWER = 50_000
MAX_MONEY = 2_100_000_000_000_000
TOTAL_TRIES = 100_000
INT_MAX = 2**31 - 1


# FastRandomContext


def rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & M32


def chacha_block(key, counter):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + key + counter
    x = state[:]

    def quarter(a, b, c, d):
        x[a] = (x[a] + x[b]) & M32
        x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & M32
        x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & M32
        x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & M32
        x[b] = rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(x, state)])


class Rng:
    def __init__(self, key=bytes(32)):
        self.key = list(struct.unpack("<8I", key))
        self.counter = [0, 0, 0, 0]
        self.buffer = b""
        self.bitbuf = 0
        self.bitbuf_size = 0

    def stream(self, n):
        out = b""
        while len(out) < n:
            if not self.buffer:
                self.buffer = chacha_block(self.key, self.counter)
                self.counter[0] += 1
            take = min(n - len(out), len(self.buffer))
            out += self.buffer[:take]
            self.buffer = self.buffer[take:]
        return out

    def rand64(self):
        return struct.unpack("<Q", self.stream(8))[0]

    def randbits(self, bits):
        if bits == 64:
            return self.rand64()
        if bits <= self.bitbuf_size:
            ret = self.bitbuf
            self.bitbuf >>= bits
            self.bitbuf_size -= bits
        else:
            gen = self.rand64()
            ret = ((gen << self.bitbuf_size) | self.bitbuf) & M64
            self.bitbuf = gen >> (bits - self.bitbuf_size)
            self.bitbuf_size = 64 + self.bitbuf_size - bits
        return ret & ((1 << bits) - 1)

    def randrange(self, bound):
        maxval = bound - 1
        while True:
            ret = self.randbits(maxval.bit_length())
            if ret <= maxval:
                return ret

    def randbool(self):
        return bool(self.randbits(1))

    def rand256(self):
        return self.stream(32)


# libstdc++


def uniform(rng, bound):
    product = rng.rand64() * bound
    low = product & M64
    if low < bound:
        threshold = (2**64 - bound) % bound
        while low < threshold:
            product = rng.rand64() * bound
            low = product & M64
    return product >> 64


def shuffle(items, rng):
    n = len(items)
    if n == 0:
        return
    i = 1
    if n % 2 == 0:
        j = uniform(rng, 2)
        items[i], items[j] = items[j], items[i]
        i += 1
    while i != n:
        swap_range = i + 1
        x = uniform(rng, swap_range * (swap_range + 1))
        first, second = x // (swap_range + 1), x % (swap_range + 1)
        items[i], items[first] = items[first], items[i]
        i += 1
        items[i], items[second] = items[second], items[i]
        i += 1


def push_heap(a, first, hole, top, value, lt):
    parent = (hole - 1) // 2
    while hole > top and lt(a[first + parent], value):
        a[first + hole] = a[first + parent]
        hole = parent
        parent = (hole - 1) // 2
    a[first + hole] = value


def adjust_heap(a, first, hole, length, value, lt):
    top = hole
    second = hole
    while second < (length - 1) // 2:
        second = 2 * (second + 1)
        if lt(a[first + second], a[first + second - 1]):
            second -= 1
        a[first + hole] = a[first + second]
        hole = second
    if length % 2 == 0 and second == (length - 2) // 2:
        second = 2 * (second + 1)
        a[first + hole] = a[first + second - 1]
        hole = second - 1
    push_heap(a, first, hole, top, value, lt)


def pop_heap(a, first, last, result, lt):
    value = a[result]
    a[result] = a[first]
    adjust_heap(a, first, 0, last - first, value, lt)


def heap_sort(a, first, last, lt):
    length = last - first
    for parent in range((length - 2) // 2, -1, -1):
        adjust_heap(a, first, parent, length, a[first + parent], lt)
    while last - first > 1:
        last -= 1
        pop_heap(a, first, last, last, lt)


class PriorityQueue:
    def __init__(self, lt):
        self.a = []
        self.lt = lt

    def push(self, value):
        self.a.append(value)
        push_heap(self.a, 0, len(self.a) - 1, 0, value, self.lt)

    def top(self):
        return self.a[0]

    def pop(self):
        if len(self.a) > 1:
            pop_heap(self.a, 0, len(self.a) - 1, len(self.a) - 1, self.lt)
        self.a.pop()

    def __len__(self):
        return len(self.a)


heap_sorts = 0


def sort(a, lt):
    n = len(a)
    if n == 0:
        return

    def swap(i, j):
        a[i], a[j] = a[j], a[i]

    def partition(first, last):
        x, y, z = first + 1, first + (last - first) // 2, last - 1
        if lt(a[x], a[y]):
            if lt(a[y], a[z]):
                swap(first, y)
            elif lt(a[x], a[z]):
                swap(first, z)
            else:
                swap(first, x)
        elif lt(a[x], a[z]):
            swap(first, x)
        elif lt(a[y], a[z]):
            swap(first, z)
        else:
            swap(first, y)
        low, high = first + 1, last
        while True:
            while lt(a[low], a[first]):
                low += 1
            high -= 1
            while lt(a[first], a[high]):
                high -= 1
            if not low < high:
                return low
            swap(low, high)
            low += 1

    def introsort(first, last, depth):
        global heap_sorts
        while last - first > 16:
            if depth == 0:
                heap_sorts += 1
                heap_sort(a, first, last, lt)
                return
            depth -= 1
            cut = partition(first, last)
            introsort(cut, last, depth)
            last = cut

    def linear_insert(i):
        value = a[i]
        while lt(value, a[i - 1]):
            a[i] = a[i - 1]
            i -= 1
        a[i] = value

    introsort(0, n, 2 * (n.bit_length() - 1))
    for i in range(1, min(n, 16)):
        if lt(a[i], a[0]):
            value = a[i]
            a[1 : i + 1] = a[0:i]
            a[0] = value
        else:
            linear_insert(i)
    for i in range(16, n):
        linear_insert(i)


# Core


class Group:
    def __init__(self, amount, weight, fee, long_term_fee, index):
        self.amount = amount
        self.weight = weight
        self.fee = fee
        self.long_term_fee = long_term_fee
        self.index = index


class Result:
    def __init__(self):
        self.inputs = []
        self.weight = 0
        self.completed = True
        self.evaluated = 0

    def add_input(self, group):
        assert group.index not in self.inputs
        self.inputs.append(group.index)
        self.weight += group.weight


NONE = "none"
WEIGHT = "weight"


def descending(a, b):
    if a.amount == b.amount:
        return (a.fee - a.long_term_fee) < (b.fee - b.long_term_fee)
    return a.amount > b.amount


def descending_effval_weight(a, b):
    if a.amount == b.amount:
        return a.weight < b.weight
    return a.amount > b.amount


def select_coins_bnb(utxo_pool, selection_target, cost_of_change, max_selection_weight):
    sort(utxo_pool, descending)
    size = len(utxo_pool)
    lookahead = [0] * size
    total_available = 0
    for index in range(size - 1, -1, -1):
        lookahead[index] = total_available
        total_available += utxo_pool[index].amount
    if total_available < selection_target:
        return NONE
    curr_selection = []
    best_selection = []
    curr_amount = 0
    curr_selection_waste = 0
    best_waste = MAX_MONEY
    curr_weight = 0
    max_tx_weight_exceeded = False
    next_utxo = 0
    curr_try = 0
    result = Result()
    is_done = False
    is_feerate_high = utxo_pool[0].fee > utxo_pool[0].long_term_fee
    while not is_done:
        should_shift, should_cut = False, False
        utxo = utxo_pool[next_utxo]
        curr_amount += utxo.amount
        curr_weight += utxo.weight
        curr_selection_waste += utxo.fee - utxo.long_term_fee
        curr_selection.append(next_utxo)
        next_utxo += 1
        curr_try += 1
        if curr_amount + lookahead[curr_selection[-1]] < selection_target:
            should_cut = True
        elif curr_weight > max_selection_weight:
            max_tx_weight_exceeded = True
            should_shift = True
        elif curr_amount > selection_target + cost_of_change:
            should_shift = True
        elif is_feerate_high and curr_selection_waste > best_waste:
            should_shift = True
        elif curr_amount >= selection_target:
            should_shift = True
            curr_waste = curr_selection_waste + (curr_amount - selection_target)
            if curr_waste <= best_waste:
                best_selection = curr_selection[:]
                best_waste = curr_waste
        if curr_try >= TOTAL_TRIES:
            result.completed = False
            break
        if next_utxo == size:
            should_cut = True
        if should_cut:
            utxo = utxo_pool[curr_selection.pop()]
            curr_amount -= utxo.amount
            curr_weight -= utxo.weight
            curr_selection_waste -= utxo.fee - utxo.long_term_fee
            should_shift = True
        while should_shift:
            if not curr_selection:
                is_done = True
                result.completed = True
                break
            next_utxo = curr_selection[-1] + 1
            utxo = utxo_pool[curr_selection.pop()]
            curr_amount -= utxo.amount
            curr_weight -= utxo.weight
            curr_selection_waste -= utxo.fee - utxo.long_term_fee
            should_shift = False
            while utxo_pool[next_utxo - 1].amount == utxo_pool[next_utxo].amount:
                if next_utxo >= size - 1:
                    should_shift = True
                    break
                next_utxo += 1
    result.evaluated = curr_try
    if not best_selection:
        return WEIGHT if max_tx_weight_exceeded else NONE
    for i in best_selection:
        result.add_input(utxo_pool[i])
    return result


def coin_grinder(utxo_pool, selection_target, change_target, max_selection_weight):
    sort(utxo_pool, descending_effval_weight)
    size = len(utxo_pool)
    lookahead = [0] * size
    min_tail_weight = [0] * size
    total_available = 0
    min_group_weight = INT_MAX
    for i in range(size):
        index = size - 1 - i
        lookahead[index] = total_available
        min_tail_weight[index] = min_group_weight
        total_available += utxo_pool[index].amount
        min_group_weight = min(min_group_weight, utxo_pool[index].weight)
    total_target = selection_target + change_target
    if total_available < total_target:
        return NONE
    curr_selection = []
    best_selection = []
    curr_amount = 0
    best_selection_amount = MAX_MONEY
    curr_weight = 0
    best_selection_weight = max_selection_weight
    max_tx_weight_exceeded = False
    next_utxo = 0
    result = Result()
    is_done = False
    curr_try = 0
    while not is_done:
        should_shift, should_cut = False, False
        utxo = utxo_pool[next_utxo]
        curr_amount += utxo.amount
        curr_weight += utxo.weight
        curr_selection.append(next_utxo)
        next_utxo += 1
        curr_try += 1
        curr_tail = curr_selection[-1]
        tail = utxo_pool[curr_tail]
        if curr_amount + lookahead[curr_tail] < total_target:
            should_cut = True
        elif curr_weight > best_selection_weight:
            if curr_weight > max_selection_weight:
                max_tx_weight_exceeded = True
            if tail.weight <= min_tail_weight[curr_tail]:
                should_cut = True
            else:
                should_shift = True
        elif curr_amount >= total_target:
            should_shift = True
            if curr_weight < best_selection_weight or (
                curr_weight == best_selection_weight and curr_amount < best_selection_amount
            ):
                best_selection = curr_selection[:]
                best_selection_weight = curr_weight
                best_selection_amount = curr_amount
        elif (
            best_selection
            and curr_weight
            + min_tail_weight[curr_tail] * ((total_target - curr_amount + tail.amount - 1) // tail.amount)
            > best_selection_weight
        ):
            if tail.weight <= min_tail_weight[curr_tail]:
                should_cut = True
            else:
                should_shift = True
        if curr_try >= TOTAL_TRIES:
            result.completed = False
            break
        if next_utxo == size:
            should_cut = True
        if should_cut:
            utxo = utxo_pool[curr_selection.pop()]
            curr_amount -= utxo.amount
            curr_weight -= utxo.weight
            should_shift = True
        while should_shift:
            if not curr_selection:
                is_done = True
                result.completed = True
                break
            next_utxo = curr_selection[-1] + 1
            utxo = utxo_pool[curr_selection.pop()]
            curr_amount -= utxo.amount
            curr_weight -= utxo.weight
            should_shift = False
            while utxo_pool[next_utxo - 1].amount == utxo_pool[next_utxo].amount:
                if next_utxo >= size - 1:
                    should_shift = True
                    break
                next_utxo += 1
    result.evaluated = curr_try
    if not best_selection:
        return WEIGHT if max_tx_weight_exceeded else NONE
    for i in best_selection:
        result.add_input(utxo_pool[i])
    return result


def select_coins_srd(utxo_pool, target_value, change_fee, rng, max_selection_weight):
    result = Result()
    heap = PriorityQueue(descending_effval_weight)
    target_value += CHANGE_LOWER + change_fee
    indexes = list(range(len(utxo_pool)))
    shuffle(indexes, rng)
    selected_eff_value = 0
    weight = 0
    max_tx_weight_exceeded = False
    for i in indexes:
        group = utxo_pool[i]
        heap.push(group)
        selected_eff_value += group.amount
        weight += group.weight
        if weight > max_selection_weight:
            max_tx_weight_exceeded = True
            while True:
                to_remove_group = heap.top()
                selected_eff_value -= to_remove_group.amount
                weight -= to_remove_group.weight
                heap.pop()
                if not (len(heap) and weight > max_selection_weight):
                    break
        if selected_eff_value >= target_value:
            while len(heap):
                result.add_input(heap.top())
                heap.pop()
            return result
    return WEIGHT if max_tx_weight_exceeded else NONE


def approximate_best_subset(rng, groups, total_lower, target_value, max_selection_weight, iterations=1000):
    best = [True] * len(groups)
    best_amount = total_lower
    rep = 0
    while rep < iterations and best_amount != target_value:
        included = [False] * len(groups)
        total = 0
        selected_coins_weight = 0
        reached_target = False
        n_pass = 0
        while n_pass < 2 and not reached_target:
            for i in range(len(groups)):
                if rng.randbool() if n_pass == 0 else not included[i]:
                    total += groups[i].amount
                    selected_coins_weight += groups[i].weight
                    included[i] = True
                    if total >= target_value and selected_coins_weight <= max_selection_weight:
                        reached_target = True
                        if total < best_amount:
                            best_amount = total
                            best = included[:]
                        total -= groups[i].amount
                        selected_coins_weight -= groups[i].weight
                        included[i] = False
            n_pass += 1
        rep += 1
    return best, best_amount


def knapsack_solver(groups, target_value, change_target, rng, max_selection_weight):
    result = Result()
    max_weight_exceeded = False
    lowest_larger = None
    applicable_groups = []
    total_lower = 0
    shuffle(groups, rng)
    for group in groups:
        if group.weight > max_selection_weight:
            max_weight_exceeded = True
            continue
        if group.amount == target_value:
            result.add_input(group)
            return result
        elif group.amount < target_value + change_target:
            applicable_groups.append(group)
            total_lower += group.amount
        elif lowest_larger is None or group.amount < lowest_larger.amount:
            lowest_larger = group
    if total_lower == target_value:
        for group in applicable_groups:
            result.add_input(group)
        if result.weight <= max_selection_weight:
            return result
        max_weight_exceeded = True
        result = Result()
    if total_lower < target_value:
        if lowest_larger is None:
            return WEIGHT if max_weight_exceeded else NONE
        result.add_input(lowest_larger)
        return result
    sort(applicable_groups, descending)
    best, best_amount = approximate_best_subset(
        rng, applicable_groups, total_lower, target_value, max_selection_weight
    )
    if best_amount != target_value and total_lower >= target_value + change_target:
        best, best_amount = approximate_best_subset(
            rng, applicable_groups, total_lower, target_value + change_target, max_selection_weight
        )
    if lowest_larger is not None and (
        (best_amount != target_value and best_amount < target_value + change_target)
        or lowest_larger.amount <= best_amount
    ):
        result.add_input(lowest_larger)
    else:
        for i in range(len(applicable_groups)):
            if best[i]:
                result.add_input(applicable_groups[i])
        if result.weight > max_selection_weight:
            if lowest_larger is None:
                return WEIGHT
            result = Result()
            result.add_input(lowest_larger)
    return result


# Cases


def fnv(numbers):
    digest = 0xCBF29CE484222325
    for number in numbers:
        digest = ((digest ^ number) * 0x100000001B3) & M64
    return digest


def context(kind, number):
    return Rng(bytes([kind]) + number.to_bytes(4, "little") + bytes(27))


ALGORITHMS = ["bnb", "cg", "srd", "knapsack"]


def selection_case(kind, number):
    g = context(kind, number)
    n = 1 + g.randrange(48)
    span = [6, 50, 5000, 100_000_000][g.randrange(4)]
    heaviest = [1, 3, 400][g.randrange(3)]
    dearest = [1, 40][g.randrange(2)]
    # SRD adds 50'000 to the target.
    scale = 20_000 if ALGORITHMS[kind] == "srd" else 1
    # Only Knapsack may see what counts for nothing or less.
    lowest = -2 if ALGORITHMS[kind] == "knapsack" else 1
    groups = []
    for index in range(n):
        amount = (lowest + g.randrange(span)) * scale
        weight = 4 * (1 + g.randrange(heaviest))
        fee = g.randrange(dearest)
        long_term_fee = g.randrange(dearest)
        groups.append(Group(amount, weight, fee, long_term_fee, index))
    total = sum(max(group.amount, 0) for group in groups)
    target = 1 + g.randrange(total + total // 8 + 1)
    extra = g.randrange(span // 4 + 1)
    limit = (1 + g.randrange(n)) * 2 * heaviest if g.randbool() else 400_000
    rng = Rng(g.rand256())
    if ALGORITHMS[kind] == "bnb":
        result = select_coins_bnb(groups, target, extra, limit)
    elif ALGORITHMS[kind] == "cg":
        result = coin_grinder(groups, target, extra, limit)
    elif ALGORITHMS[kind] == "srd":
        result = select_coins_srd(groups, target, extra, rng, limit)
    else:
        result = knapsack_solver(groups, target, extra, rng, limit)
    order = fnv(group.index for group in groups)
    if isinstance(result, Result):
        inputs = ",".join(str(index) for index in sorted(result.inputs))
        outcome = f"{inputs} weight {result.weight} tries {result.evaluated} done {int(result.completed)}"
    else:
        outcome = result
    return f"{ALGORITHMS[kind]} {number}: {outcome} order {order:016x} next {rng.rand64():016x}"


def sort_case(number):
    g = context(4, number)
    n = 1 + g.randrange(300)
    span = [1, 2, 5, 40, 100_000][g.randrange(5)]
    a = [(g.randrange(span), index) for index in range(n)]
    sort(a, lambda x, y: x[0] < y[0])
    return f"sort {number}: order {fnv(index for _, index in a):016x}"


def killer(n):
    """Keys on which sort's splits are as bad as they can be (McIlroy, "A Killer Adversary for Quicksort", 1999)."""
    gas = n
    value = [gas] * n
    state = {"solid": 0, "candidate": 0}

    def lt(x, y):
        if value[x] == gas and value[y] == gas:
            value[x if x == state["candidate"] else y] = state["solid"]
            state["solid"] += 1
        if value[x] == gas:
            state["candidate"] = x
        elif value[y] == gas:
            state["candidate"] = y
        return value[x] < value[y]

    sort(list(range(n)), lt)
    return value


def killer_case(n, divisor):
    global heap_sorts
    keys = [key // divisor for key in killer(n)]
    heap_sorts = 0
    a = [(key, index) for index, key in enumerate(keys)]
    sort(a, lambda x, y: x[0] < y[0])
    assert heap_sorts > 0
    text = ",".join(str(key) for key in keys)
    return f"keys {n}: {text} order {fnv(index for _, index in a):016x}"


def shuffle_case(n):
    a = list(range(n))
    rng = Rng()
    shuffle(a, rng)
    return f"shuffle {n}: order {fnv(a):016x} next {rng.rand64():016x}"


def generate_change_target(payment_value, change_fee, rng):
    if payment_value <= CHANGE_LOWER // 2:
        return change_fee + CHANGE_LOWER
    upper_bound = min(payment_value * 2, 1_000_000)
    return change_fee + rng.randrange(upper_bound - CHANGE_LOWER) + CHANGE_LOWER


def change_case(payment_value):
    rng = context(5, payment_value)
    targets = [generate_change_target(payment_value, 300, rng) for _ in range(3)]
    return f"change {payment_value}: {','.join(map(str, targets))} next {rng.rand64():016x}"


def main():
    for n in range(40):
        print(shuffle_case(n))
    print(shuffle_case(1000))
    for number in range(200):
        print(sort_case(number))
    print(killer_case(64, 1))
    print(killer_case(200, 2))
    print(killer_case(300, 2))
    for payment_value in [0, 1, 24_999, 25_000, 25_001, 25_002, 40_000, 499_999, 500_000, 500_001, 123_456_789]:
        print(change_case(payment_value))
    for kind in range(len(ALGORITHMS)):
        for number in range(150):
            print(selection_case(kind, number))


if __name__ == "__main__":
    main()
