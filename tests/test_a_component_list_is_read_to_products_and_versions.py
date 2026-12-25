"""A customer's own list of components, in six formats, becomes products and versions.

``assurance.advisories.lists`` reads what the customer's own tools print. Held here:

- each format's ordinary output is read whole, and one product at one version is one
  component;
- a package that is not known to be the public index's is ``guessed`` and never ``exact``,
  and a bill of materials never says ``installed``;
- a row that cannot be read is counted with its place, and what is not installed is counted
  apart: neither is dropped without a word;
- no path of the customer's machine and no login in an address is kept;
- each bound is asked before the text is parsed, a list past one is refused whole, and a tree
  has an end however deep it goes;
- what a list takes follows its length, held by processor time.

Every package, version and host here is invented.
"""

from __future__ import annotations

import io
import json
import re
import time

import pytest

from assurance.advisories import lists, product_ids

INDEX = "https://registry.npmjs.org/"


def _row(product, version, name=None, basis="exact", version_basis="installed", packages=()):
    name = product.rpartition("/")[2] if name is None else name
    return lists.Component(product, basis, name, version, version_basis, packages)


def _read(document, form, **more):
    raw = document if isinstance(document, bytes) else json.dumps(document).encode()
    return lists.read_list(raw, form, **more)


def _code(source, form, **more):
    with pytest.raises(lists.ListRefused) as caught:
        lists.read_list(source, form, **more)
    assert str(caught.value) == lists.REFUSALS[caught.value.code]
    return caught.value.code


def _npm(name, version="1.0.0", **more):
    return {"version": version, "resolved": f"{INDEX}{name}/-/x-{version}.tgz", **more}


PIP = [{"name": "Orrery_Core", "version": "1.4.2"}, {"name": "kelp", "version": "2.0.0b1"}]
NPM = {
    "name": "the-customers-own",
    "version": "9.9.9",
    "dependencies": {
        "orrery": _npm("orrery", "1.4.2", dependencies={"@tessel/loom": _npm("@tessel/loom", "0.3.0")}),
        # What it already listed npm writes again without its address, and what is optional
        # and was not installed it writes as nothing at all.
        "sextant": _npm("sextant", "2.0.0", dependencies={"orrery": {"version": "1.4.2"}, "optional": {}}),
        "absent": {"required": "^1.0.0", "missing": True},
    },
}
DPKG = (
    b"libtide6\t1.10.2-5+b1\ttide\t1.10.2-5\tii \n"
    b"tide-tools\t2:9.0-1\ttide\t1.10.2-5\tii \n"
    b"orrery\t2:3.0~rc1-1\torrery\t2:3.0~rc1-1\tii \n"
    b"left-behind\t1.0\tleft-behind\t1.0\trc \n"
)
RPM = b"orrery\t0\t1.4.2\t7.nw9\nkelp\t2\t5.1\t1.nw9\ngpg-pubkey\t0\tabc\tdef\n"
CYCLONE = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"timestamp": "2026-12-20T09:00:00+01:00", "component": {"name": "the-customers-own"}},
    "components": [
        {"type": "library", "name": "loom", "version": "0.3.0", "purl": "pkg:npm/%40tessel/loom@0.3.0?os=linux#lib"},
        {"type": "library", "name": "orrery", "purl": "pkg:pypi/Orrery_Core@1.4.2", "components": [
            {"type": "library", "name": "vaultgate", "version": "4.1"},
        ]},
        {"type": "file", "name": "/srv/app/main.py"},
    ],
}
SPDX = {
    "spdxVersion": "SPDX-2.3",
    "creationInfo": {"created": "2026-12-20T08:00:00Z"},
    "documentDescribes": ["SPDXRef-own"],
    "packages": [
        {"name": "the-customers-own", "SPDXID": "SPDXRef-own", "versionInfo": "9.9.9", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:npm/the-customers-own@9.9.9"},
        ]},
        {"name": "orrery", "SPDXID": "SPDXRef-1", "versionInfo": "1.4.2", "externalRefs": [
            {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x"},
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/orrery@1.4.2"},
        ]},
        {"name": "vaultgate", "versionInfo": "NOASSERTION"},
    ],
}
OTHER = "other:not-said/vaultgate"

ORDINARY = [
    ("pip", PIP, {}, None, [_row("pkg:pypi/orrery-core", "1.4.2", "Orrery_Core"), _row("pkg:pypi/kelp", "2.0.0b1")], 0),
    ("npm", NPM, {}, None, [
        _row("pkg:npm/orrery", "1.4.2"),
        _row("pkg:npm/%40tessel/loom", "0.3.0", "@tessel/loom"),
        _row("pkg:npm/sextant", "2.0.0"),
    ], 2),
    ("dpkg", DPKG, {"distribution": "debian"}, None, [
        _row("pkg:deb/debian/tide", "1.10.2-5", packages=("libtide6 1.10.2-5+b1", "tide-tools 2:9.0-1")),
        _row("pkg:deb/debian/orrery", "2:3.0~rc1-1", packages=("orrery 2:3.0~rc1-1",)),
    ], 1),
    ("rpm", RPM, {"distribution": "northwind"}, None, [
        _row("pkg:rpm/northwind/orrery", "1.4.2-7.nw9"), _row("pkg:rpm/northwind/kelp", "2:5.1-1.nw9"),
    ], 1),
    ("cyclonedx", CYCLONE, {}, "2026-12-20T08:00:00.000000Z", [
        _row("pkg:npm/%40tessel/loom", "0.3.0", version_basis="locked"),
        _row("pkg:pypi/orrery-core", "1.4.2", "orrery", version_basis="locked"),
        _row(OTHER, "4.1", basis="guessed", version_basis="locked"),
    ], 1),
    ("spdx", SPDX, {}, "2026-12-20T08:00:00.000000Z", [
        _row("pkg:npm/orrery", "1.4.2", version_basis="locked"),
        _row(OTHER, None, basis="guessed", version_basis="none"),
    ], 1),
]


@pytest.mark.parametrize("form, document, more, made_at, components, passed", ORDINARY, ids=[c[0] for c in ORDINARY])
def test_an_ordinary_list_of_every_format_is_read_whole(form, document, more, made_at, components, passed):
    read = _read(document, form, **more)
    assert read == lists.ListRead(form, made_at, tuple(components), 0, (), passed)
    raw = document if isinstance(document, bytes) else json.dumps(document).encode()
    assert lists.read_list(io.BytesIO(raw), form, **more) == read


def test_every_format_has_an_ordinary_list_here():
    assert tuple(case[0] for case in ORDINARY) == lists.FORMATS


# ------------------------------------------------------------------ how well it is known


@pytest.mark.parametrize("form, document, basis", [
    ("pip", [{"name": "orrery", "version": "1.0", "editable_project_location": "/srv/orrery"}], "guessed"),
    ("npm", {"dependencies": {"orrery": {"version": "1.0.0", "resolved": "file:../orrery"}}}, "guessed"),
    ("npm", {"dependencies": {"orrery": {"version": "1.0.0", "resolved": "git+ssh://git@h.example/o.git#a1"}}}, "guessed"),
    ("npm", {"dependencies": {"orrery": {"version": "1.0.0", "resolved": f"{INDEX}orrery"}}}, "guessed"),
    ("npm", {"dependencies": {"orrery": {"version": "1.0.0", "resolved": 7}}}, "guessed"),
    ("npm", {"dependencies": {"orrery": {"version": "1.0.0"}}}, "exact"),
    ("cyclonedx", {**CYCLONE, "components": [{"name": "orrery", "version": "1.0"}]}, "guessed"),
    ("cyclonedx", {**CYCLONE, "components": [
        {"name": "orrery", "purl": "pkg:npm/orrery@1.0.0?vcs_url=git%2Bssh://git@h.example/o.git"}]}, "guessed"),
    ("cyclonedx", {**CYCLONE, "components": [
        {"name": "orrery", "purl": "pkg:cargo/orrery@1.0.0?download_url=file:///srv/orrery"}]}, "guessed"),
    ("cyclonedx", {**CYCLONE, "components": [{"name": "orrery", "purl": "pkg:deb/x/orrery@1?arch=amd64"}]}, "exact"),
], ids=["from a folder", "npm, a folder", "npm, a repository", "npm, half an address", "npm, no text", "npm, none given",
        "no address", "a repository", "a download", "an architecture"])
def test_a_package_that_may_not_be_the_index_s_is_guessed(form, document, basis):
    [found] = _read(document, form).components
    assert found.id_basis == basis


def test_an_npm_package_under_another_name_is_the_one_its_address_names():
    """Two packages of one project ask for two versions, and one is installed under a name
    of its own. The rows that repeat it carry that name and no address."""
    tree = {"dependencies": {
        "orrery-old": {"version": "1.0.0", "resolved": f"{INDEX}orrery/-/orrery-1.0.0.tgz"},
        "loom-old": {"version": "0.1.0", "resolved": f"{INDEX}@tessel%2floom/-/loom-0.1.0.tgz"},
        "sextant": _npm("sextant", dependencies={"orrery-old": {"version": "1.0.0"}}),
    }}
    read = _read(tree, "npm")
    assert [(c.product_id, c.name, c.id_basis) for c in read.components] == [
        ("pkg:npm/orrery", "orrery", "exact"),
        ("pkg:npm/%40tessel/loom", "@tessel/loom", "exact"),
        ("pkg:npm/sextant", "sextant", "exact"),
    ]


def test_a_repeated_row_never_makes_a_package_better_known_than_the_row_it_repeats():
    tree = {"dependencies": {
        "a": _npm("a", dependencies={"orrery": {"version": "1.0.0"}}),
        "orrery": {"version": "1.0.0", "resolved": "git+ssh://git@h.example/o.git#a1"},
    }}
    [found] = [c for c in _read(tree, "npm").components if c.name == "orrery"]
    assert found.id_basis == "guessed"


def test_a_bill_is_of_its_subject_and_does_not_list_it_unless_everything_is_its_subject():
    said = {"relationships": [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-own"},
        {"spdxElementId": "SPDXRef-own", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-1"},
    ], "documentDescribes": ...}
    document = {name: value for name, value in {**SPDX, **said}.items() if value is not ...}
    assert _read(document, "spdx") == _read(SPDX, "spdx")
    packages = [{"name": f"a{at}", "SPDXID": f"S{at}"} for at in range(3)]
    every = _read({**SPDX, "packages": packages, "documentDescribes": ["S0", "S1", "S2"]}, "spdx")
    assert len(every.components) == 3 and every.passed_over == 0


def test_a_distribution_s_package_is_known_by_the_source_it_was_built_from():
    """The installed package and its source have versions of their own, and an advisory of a
    distribution speaks of the source."""
    lines = b"".join(b"libtide-%d\t5:%d\ttide\t1.0-1\tii \n" % (at, at) for at in range(3))
    [found] = _read(lines, "dpkg", distribution="ubuntu").components
    assert (found.product_id, found.version) == ("pkg:deb/ubuntu/tide", "1.0-1")
    assert found.packages == ("libtide-0 5:0", "libtide-1 5:1", "libtide-2 5:2")
    assert _code(b"tide\t1.0-1\tii \n", "dpkg", distribution="ubuntu") == "not_readable", "without its source"


def test_the_commands_a_customer_is_given_print_the_fields_that_are_read():
    assert re.findall(r"\$\{([^}]*)\}", lists.DPKG_COMMAND) == [
        "Package", "Version", "source:Package", "source:Version", "db:Status-Abbrev"]
    assert re.findall(r"%\{([^}]*)\}", lists.RPM_COMMAND) == ["NAME", "EPOCHNUM", "VERSION", "RELEASE"]
    for command in (lists.DPKG_COMMAND, lists.RPM_COMMAND):
        assert "\n" not in command and command.count("\\t") + 1 == len(re.findall(r"\{", command))


def test_one_product_at_one_version_is_one_component_known_as_well_as_its_best_row():
    tree = {"dependencies": {
        "orrery": {"version": "1.0.0", "resolved": "file:../o"},
        "a": _npm("a", dependencies={"orrery": _npm("orrery", "1.0.0")}),
        "b": _npm("b", dependencies={"orrery": _npm("orrery", "1.0.1")}),
        "c": _npm("c", dependencies={"orrery": {"version": "1.0.0", "resolved": "file:../o"}}),
    }}
    found = [(c.version, c.id_basis) for c in _read(tree, "npm").components if c.name == "orrery"]
    assert found == [("1.0.0", "exact"), ("1.0.1", "exact")]


def test_a_bill_of_materials_speaks_of_the_build_and_never_of_what_is_installed():
    for form, document in (("cyclonedx", CYCLONE), ("spdx", SPDX)):
        assert {c.version_basis for c in _read(document, form).components} <= {"locked", "none"}


def test_the_version_beside_a_name_is_taken_before_the_one_inside_its_address():
    entry = {"name": "orrery", "version": "1.5.0", "purl": "pkg:npm/orrery@1.4.2"}
    [found] = _read({**CYCLONE, "components": [entry]}, "cyclonedx").components
    assert found.version == "1.5.0"


# ------------------------------------------------------------------ rows that cannot be read


@pytest.mark.parametrize("form, document, more, places", [
    ("pip", [7, {"name": ""}, *PIP, {"name": "a\nb", "version": "1"}, {"name": "../x", "version": "1"}], {}, (1, 2, 5, 6)),
    ("npm", {"dependencies": {"a": 7, "b": _npm("b"), "../c": {"version": "1.0.0"}, "d": _npm("../d")}}, {}, (1, 3, 4)),
    ("dpkg", b"orrery\nkelp\t1.0\tkelp\t1.0\tii \na\tb\tc\td\te\tf\nodd\t1.0\todd\t1.0\t??\nx\t\tx\t1\tii \nx\t1\tx\t\tii \n",
     {"distribution": "debian"}, (1, 3, 4, 5, 6)),
    ("rpm", b"orrery\t0\t1.0\t1\nkelp\t0\t\t1\nkelp\n", {"distribution": "northwind"}, (2, 3)),
    ("cyclonedx", {**CYCLONE, "components": [
        7, {"name": "ok"}, {"name": "x", "purl": "npm/x"}, {"name": "lib/x"}, {"version": "1"},
    ]}, {}, (1, 3, 4, 5)),
    ("spdx", {**SPDX, "packages": [{"name": "ok"}, {"name": None}, "x"]}, {}, (2, 3)),
], ids=lists.FORMATS)
def test_a_row_that_cannot_be_read_is_counted_with_its_place(form, document, more, places):
    read = _read(document, form, **more)
    assert (read.unread, read.unread_places) == (len(places), places)
    assert read.components


def test_every_unread_row_is_counted_and_the_first_places_are_named():
    read = _read([{"name": "ok", "version": "1"}, *[7] * 50], "pip")
    assert read.unread == 50 and read.unread_places == tuple(range(2, 2 + lists.MAX_PLACES))


def test_a_debian_package_that_is_unpacked_and_not_set_up_is_there():
    read = _read(b"a\t1\ta\t1\tiU \nb\t1\tb\t1\tiF \nc\t1\tc\t1\tun \n", "dpkg", distribution="debian")
    assert [c.name for c in read.components] == ["a", "b"] and read.passed_over == 1


# ------------------------------------------------------------------ what is not kept


def test_no_path_and_no_login_of_the_customer_s_is_kept():
    planted = "plantedlogin"
    login = f"https://user:{planted}@host.example/x"
    path = f"/home/{planted}/app"
    held = [
        _read([{"name": "a", "version": "1", "editable_project_location": path},
               {"name": "b", "version": f"file://{path}"}, {"name": "c", "version": login}], "pip"),
        _read({"path": path, "dependencies": {
            "a": {"version": "1.0.0", "resolved": login},
            "b": {"version": f"git+{login}", "resolved": login},
            "c": {"version": f"1.0@{planted}", "resolved": f"file:{path}", "path": path},
        }}, "npm"),
        _read({**CYCLONE, "components": [
            {"name": "a", "purl": f"pkg:npm/a@1.0.0?download_url={login}#{path}"},
            {"name": path, "purl": "pkg:npm/b@1.0.0"},
            {"name": f"C:\\{planted}\\c", "purl": "pkg:npm/c@1.0.0"},
            {"name": path, "version": "1"},
            {"name": f"D:\\{planted}\\g", "version": "1"},
            {"name": "d", "purl": f"pkg:generic/d@user:{planted}@host.example/x"},
            {"name": "e", "purl": f"pkg:generic/e@{login}"},
            {"name": "f", "purl": f"pkg:npm/f@git%2Bhttps%3A%2F%2Fuser%3A{planted}%40host.example"},
        ]}, "cyclonedx"),
    ]
    for read in held:
        assert planted not in repr(read), read
    assert [(c.name, c.version, c.version_basis) for c in held[2].components] == [
        ("a", "1.0.0", "locked"), ("b", "1.0.0", "locked"), ("c", "1.0.0", "locked"), ("f", None, "none"),
    ]
    assert held[2].unread == 4
    assert [c.version for c in held[0].components] == ["1", None, None]


def test_a_refusal_says_nothing_of_what_the_list_holds():
    for code in lists.REFUSALS:
        said = str(lists.ListRefused(code))
        assert not {"\u2014", "\u2013", "!"} & set(said) and not re.search(r"\b(safe|secure|clean)\b", said)


# ------------------------------------------------------------------ refused whole


@pytest.mark.parametrize("source, form, more, code", [
    (b"[]", "yarn", {}, "format_unknown"),
    (b"[]", None, {}, "format_unknown"),
    (DPKG, "dpkg", {}, "distribution_needed"),
    (RPM, "rpm", {"distribution": ""}, "distribution_needed"),
    (RPM, "rpm", {"distribution": "a/b"}, "distribution_needed"),
    (b"{", "pip", {}, "not_readable"),
    (b"\xff", "npm", {}, "not_readable"),
    (b"\xff\t1\tx\t1\tii ", "dpkg", {"distribution": "debian"}, "not_readable"),
    (b'[{"name": "a", "name": "b", "version": "1"}]', "pip", {}, "not_readable"),
    (b"{}", "pip", {}, "not_readable"),
    (b"[]", "npm", {}, "not_readable"),
    (b'{"dependencies": []}', "npm", {}, "not_readable"),
    (b"orrery 1.0\nkelp 2.0\n", "dpkg", {"distribution": "debian"}, "not_readable"),
    (b"[" * 200_000, "npm", {}, "not_readable"),
    (json.dumps(SPDX).encode(), "cyclonedx", {}, "not_readable"),
    (json.dumps(CYCLONE).encode(), "spdx", {}, "not_readable"),
    (json.dumps({**CYCLONE, "components": {}}).encode(), "cyclonedx", {}, "not_readable"),
    (json.dumps({**CYCLONE, "specVersion": "2.0"}).encode(), "cyclonedx", {}, "version_not_read"),
    (json.dumps({"@context": "x", "@graph": []}).encode(), "spdx", {}, "version_not_read"),
    (b"[]", "pip", {}, "holds_nothing"),
    (b"[7, 7]", "pip", {}, "holds_nothing"),
    (b"{}", "npm", {}, "holds_nothing"),
], ids=lambda value: None)
def test_a_text_that_is_not_the_list_it_is_said_to_be_is_refused(source, form, more, code):
    assert _code(source, form, **more) == code


def test_a_list_is_refused_by_its_length_before_it_is_parsed_or_read_to_its_end(monkeypatch):
    class Endless(io.RawIOBase):
        asked = 0

        def read(self, size=-1):
            assert size >= 0, "nobody asks for the whole of a file"
            self.asked += size
            return b" " * size

    monkeypatch.setattr(lists.strict, "loads", lambda *a, **k: pytest.fail("it was parsed"))
    source = Endless()
    assert _code(source, "pip") == "too_large"
    assert source.asked == lists.MAX_BYTES + 1
    assert _code(b" " * (lists.MAX_BYTES + 1), "npm") == "too_large"


def test_a_list_at_a_bound_is_read_and_one_past_it_is_refused_whole(monkeypatch):
    monkeypatch.setattr(lists, "MAX_COMPONENTS", 3)
    entries = [{"name": f"a{at}", "version": "1"} for at in range(4)]
    assert len(_read([*entries[:3], entries[0]], "pip").components) == 3
    assert _code(json.dumps(entries).encode(), "pip") == "too_many"
    monkeypatch.setattr(lists, "MAX_NODES", 4)
    for form, build in (
        ("npm", lambda n: {"dependencies": {f"r{at}": _npm("orrery") for at in range(n)}}),
        ("cyclonedx", lambda n: {**CYCLONE, "components": [{"name": "orrery"}] * n}),
    ):
        assert len(_read(build(4), form).components) == 1
        assert _code(json.dumps(build(5)).encode(), form) == "too_many"


def test_a_tree_as_deep_as_its_reader_goes_is_walked_without_a_call_for_each_level():
    depth = 400
    tree = _npm("leaf")
    for at in range(depth):
        tree = _npm(f"n{at}", dependencies={f"x{at}": tree})
    assert len(_read({"dependencies": {"root": tree}}, "npm").components) == depth + 1
    deep = {"name": "leaf"}
    for at in range(depth):
        deep = {"name": f"n{at}", "components": [deep]}
    assert len(_read({**CYCLONE, "components": [deep]}, "cyclonedx").components) == depth + 1


def test_anything_shaped_like_a_list_is_read_or_refused_and_raises_nothing_else():
    odd = (None, 7, True, 1.5, "x", "", [], {}, [[]], {"name": "a"}, {"name": 7}, {"name": "a", "version": [1]})
    for form, base, holder in (
        ("pip", None, None), ("npm", {}, "dependencies"), ("cyclonedx", CYCLONE, "components"), ("spdx", SPDX, "packages"),
    ):
        for one in odd:
            for value in (one, [one], {"a": one}, [{"name": "a", "purl": one, "externalRefs": one, "components": one}]):
                document = value if base is None else {**base, holder: value}
                try:
                    _read(document, form)
                except lists.ListRefused as refused:
                    assert refused.code in lists.REFUSALS


# ------------------------------------------------------------------ package addresses


@pytest.mark.parametrize("address, read", [
    ("pkg:pypi/Orrery_Core@1.4.2", ("pkg:pypi/orrery-core", "1.4.2", True)),
    ("pkg:npm/@tessel/loom@0.3.0", ("pkg:npm/%40tessel/loom", "0.3.0", True)),
    ("pkg:npm/%40tessel/loom", ("pkg:npm/%40tessel/loom", None, True)),
    ("PKG:NPM/orrery@1.0.0", ("pkg:npm/orrery", "1.0.0", True)),
    ("pkg:golang/example.org/kelp/v2@v2.6.4", ("pkg:golang/example.org/kelp/v2", "v2.6.4", True)),
    ("pkg:deb/debian/libtide%2B%2B6@1.0?arch=amd64", ("pkg:deb/debian/libtide++6", "1.0", True)),
    ("pkg:npm/../x@1", None),
    ("pkg:npm/%2e%2e/x@1", None),
    ("pkg:npm", None),
    ("npm/orrery", None),
    ("pkg:deb/%2e%2e/x@1", None),
    ("pkg:npm/" + "x" * 3_000, None),
    ("pkg:npm/orrery@1.0.0?download_url=" + "x" * 3_000, ("pkg:npm/orrery", "1.0.0", False)),
    (7, None),
])
def test_two_spellings_of_one_address_are_one_product(address, read):
    assert product_ids.of_address(address) == read


# ------------------------------------------------------------------ what it costs

#: Four times the input may take at most this many times as long. A cost that follows the
#: length comes near 4, and one that follows its square comes near 16.
MOST_GROWTH = 8.0


def _seconds(run):
    """The processor time of one ``run``, least of three, each long enough to be measured."""
    began, times = time.process_time(), 0
    while time.process_time() - began < 0.02:
        run()
        times += 1
    least = float("inf")
    for _ in range(3):
        began = time.process_time()
        for _ in range(times):
            run()
        least = min(least, (time.process_time() - began) / times)
    return least


def _growth(of, size):
    return _seconds(of(4 * size)) / _seconds(of(size))


def _reading(document, form, **more):
    raw = document if isinstance(document, bytes) else json.dumps(document).encode()
    return lambda: lists.read_list(raw, form, **more)


def _refusing(raw, form):
    def run():
        with pytest.raises(lists.ListRefused):
            lists.read_list(raw, form)

    return run


COSTS = {
    "pip": lambda n: _reading([{"name": f"a{at}", "version": "1"} for at in range(n)], "pip"),
    "npm, side by side": lambda n: _reading({"dependencies": {f"a{at}": _npm(f"a{at}") for at in range(n)}}, "npm"),
    "dpkg": lambda n: _reading(b"".join(b"a%d\t1\ta%d\t1\tii \n" % (at, at) for at in range(n)), "dpkg", distribution="debian"),
    "dpkg, one source": lambda n: _reading(
        b"".join(b"a%d\t1\ta\t1\tii \n" % at for at in range(n)), "dpkg", distribution="debian"),
    "rpm": lambda n: _reading(b"".join(b"a%d\t0\t1\t1\n" % at for at in range(n)), "rpm", distribution="northwind"),
    "cyclonedx": lambda n: _reading({**CYCLONE, "components": [{"name": f"a{at}"} for at in range(n)]}, "cyclonedx"),
    "spdx": lambda n: _reading({**SPDX, "packages": [{"name": f"a{at}"} for at in range(n)]}, "spdx"),
    "references of one package": lambda n: _reading(
        {**SPDX, "packages": [{"name": "a", "externalRefs": [{"referenceType": "x"}] * n}]}, "spdx"),
    "one long line": lambda n: _reading(b"a\t1\ta\t1\tii \n" + b"x\t" * (10 * n), "dpkg", distribution="debian"),
    "nesting": lambda n: _refusing(b"[" * (100 * n), "npm"),
}


@pytest.mark.parametrize("what", sorted(COSTS))
def test_a_list_takes_no_longer_than_its_length_asks(what):
    assert _growth(COSTS[what], 300) < MOST_GROWTH, what


def test_the_measure_catches_a_reader_that_grows_too_fast():
    def slow(size):
        names = [f"a{at}" for at in range(size)]
        return lambda: [name for name in names if names.count(name) > 1]

    assert _growth(slow, 300) > MOST_GROWTH
