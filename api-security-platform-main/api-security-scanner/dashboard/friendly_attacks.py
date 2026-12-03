"""Plain-language names for attack types (Simple view, 2026-12-03).

The results page has two views. Technical view shows the raw detector
vocabulary (``SQL_Injection``, ``L1 10.0 · L2 22.7`` ...). Simple view —
the default — explains the same findings to a non-technical reader:

- a friendly title ("Database attack possible"),
- the proper technical name kept small underneath it ("SQL Injection"),
  so the screen still works when presented to a technical audience,
- one plain sentence saying what the finding means for the site owner,
- the verdict in words ("Confirmed problem" / "Possible problem —
  needs a manual check" / "Low-risk note").

This module is the single source of truth for that wording. The
completed results page reads it server-side; the live (in-progress)
view receives the same table as JSON embedded in the page, so the two
renderings can never drift apart. Detection is untouched — this is a
presentation layer only, and every count still comes from
``results_grouping.summarize_findings`` / ``group_findings``.

Coverage rule: EVERY attack type the scanner can store on a finding
has an entry here. ``tests/test_friendly_attacks.py`` enumerates the
types from the detector/scorer/pipeline sources and fails if a new
type shows up without an entry. Unknown types (e.g. written by a
newer scanner than this dashboard) fall back to a title-cased name
plus a generic sentence — never raw ``Snake_Case``.
"""

# attack_type -> (proper technical name, friendly title, plain sentence)
#
# The proper name is the term of art a technical reader (or an FYP
# supervisor) expects; variant detector spellings of the same attack
# (SQL_Injection_GET / _Error / _Time / _Credential are probe methods,
# not different attacks) share the base attack's entry values.
ATTACK_INFO = {
    "SQL_Injection": (
        "SQL Injection",
        "Database attack possible",
        "Attackers may be able to trick this page's database into "
        "showing, changing, or deleting data it should keep private.",
    ),
    "SQL_Injection_GET": (
        "SQL Injection",
        "Database attack possible",
        "Attackers may be able to trick this page's database into "
        "showing, changing, or deleting data it should keep private.",
    ),
    "SQL_Injection_Error": (
        "SQL Injection",
        "Database attack possible",
        "Attackers may be able to trick this page's database into "
        "showing, changing, or deleting data it should keep private.",
    ),
    "SQL_Injection_Time": (
        "SQL Injection",
        "Database attack possible",
        "Attackers may be able to trick this page's database into "
        "showing, changing, or deleting data it should keep private.",
    ),
    "SQL_Injection_Credential": (
        "SQL Injection",
        "Database attack possible",
        "Attackers may be able to trick this page's database into "
        "showing, changing, or deleting data it should keep private.",
    ),
    "XSS": (
        "Cross-Site Scripting (XSS)",
        "Malicious script can be injected into the page",
        "Attackers can place their own script into this page, so "
        "visitors' browsers run code the site never intended — a way "
        "to steal logins or change what users see.",
    ),
    "Cross_Site_Scripting": (
        "Cross-Site Scripting (XSS)",
        "Malicious script can be injected into the page",
        "Attackers can place their own script into this page, so "
        "visitors' browsers run code the site never intended — a way "
        "to steal logins or change what users see.",
    ),
    "Command_Injection": (
        "Command Injection",
        "Attackers can run commands on the server",
        "Attackers may be able to make the server run their own system "
        "commands, which can hand them control of the machine.",
    ),
    "Command_Injection_Time": (
        "Command Injection",
        "Attackers can run commands on the server",
        "Attackers may be able to make the server run their own system "
        "commands, which can hand them control of the machine.",
    ),
    "Local_File_Inclusion": (
        "Local File Inclusion",
        "Private files on the server can be exposed",
        "Attackers may be able to read files stored on the server — "
        "such as configuration files — that were never meant to be "
        "public.",
    ),
    "XXE": (
        "XML External Entity (XXE)",
        "Crafted data can make the server read private files",
        "Attackers can send specially crafted data that tricks the "
        "server into reading its own files or contacting internal "
        "systems.",
    ),
    "GraphQL_Introspection": (
        "GraphQL Introspection Exposure",
        "The site's full data map is visible",
        "Anyone can download a complete map of the site's data and "
        "operations, which makes planning a targeted attack much "
        "easier.",
    ),
    "Open_Redirect": (
        "Open Redirect",
        "Links can bounce visitors to a fake site",
        "Attackers can craft links that start on this trusted site "
        "but send visitors to a look-alike fake site, often to steal "
        "passwords.",
    ),
    "Auth_Weakness": (
        "Authentication Weakness",
        "The login can be bypassed",
        "The sign-in protection on this page looks weak, so attackers "
        "may be able to get in without the real password.",
    ),
    "Broken_Authentication": (
        "Broken Authentication",
        "The login can be bypassed",
        "The sign-in protection on this page looks weak, so attackers "
        "may be able to get in without the real password.",
    ),
    "Broken_Authentication_JWT": (
        "Broken Authentication (JWT)",
        "Login tokens can be forged",
        "The tokens this site uses to keep users signed in may be "
        "forgeable, letting an attacker pretend to be another user.",
    ),
    "BOLA_IDOR": (
        "Broken Object Level Authorization (BOLA/IDOR)",
        "Users may see other people's data",
        "By changing a number or ID in the address, a user may be "
        "able to open records that belong to someone else.",
    ),
    "Mass_Assignment": (
        "Mass Assignment",
        "Hidden account settings can be changed",
        "Attackers may be able to set fields they were never shown — "
        "like making their own account an administrator.",
    ),
    "CORS_Misconfiguration": (
        "CORS Misconfiguration",
        "Other websites can read this site's data",
        "The site tells browsers that outside websites may read its "
        "responses, which can leak signed-in users' data to sites "
        "they did not choose.",
    ),
    "Security_Misconfiguration": (
        "Security Misconfiguration",
        "Unsafe website settings",
        "Some protective settings on this page are missing or unsafe, "
        "which makes other attacks easier.",
    ),
    "Sensitive_Data_Exposure": (
        "Sensitive Data Exposure",
        "Private data is visible in responses",
        "This page reveals private information — such as personal "
        "details — to anyone who asks, without proving who they are.",
    ),
    "Verbose_Error_Exposure": (
        "Verbose Error Exposure",
        "Error messages reveal too much",
        "Detailed error messages give attackers a map of how the site "
        "is built inside, helping them aim the next attack.",
    ),
    "CSRF": (
        "Cross-Site Request Forgery (CSRF)",
        "Other sites can act as a signed-in user",
        "This form has no protection against another website silently "
        "submitting it in a signed-in user's name.",
    ),
    "Rate_Limit_Observation": (
        "Missing Rate Limiting",
        "Nothing slows down repeated guessing",
        "The page allows unlimited rapid attempts, so attackers can "
        "keep guessing passwords or codes without being slowed down.",
    ),
    "Network_Error": (
        "Network Error (target unreachable)",
        "The page could not be reached",
        "The scanner could not get a response from this page, so it "
        "could not be tested. This is a connection problem, not an "
        "attack.",
    ),
    "Application_Request_Timeout": (
        "Request Timeout (target unreachable)",
        "The page took too long to answer",
        "This page did not respond in time, so the scanner could not "
        "test it.",
    ),
    "Application_Connection_Reset": (
        "Connection Reset (target unreachable)",
        "The connection dropped mid-test",
        "The server closed the connection during testing, so this "
        "page could not be fully checked.",
    ),
    "None": (
        "Unclassified",
        "Something unusual was noticed",
        "The scanner spotted behaviour it could not match to a known "
        "attack, so it is recorded here for a closer look.",
    ),
    # The SARIF exporter's fallback label for a finding with no stored
    # attack type; same presentation as "None".
    "Unknown": (
        "Unclassified",
        "Something unusual was noticed",
        "The scanner spotted behaviour it could not match to a known "
        "attack, so it is recorded here for a closer look.",
    ),
}

_GENERIC_SENTENCE = (
    "The scanner flagged unusual behaviour on this page that does "
    "not match a standard description yet."
)

# finding_status -> the verdict a non-technical reader sees first.
VERDICT_LABELS = {
    "Confirmed": "Confirmed problem",
    "Suspected": "Possible problem — needs a manual check",
    "Informational": "Low-risk note",
}


def _title_case(attack_type):
    """'Some_New_Thing' -> 'Some New Thing' (fallback display name)."""
    return " ".join(
        part.capitalize() for part in str(attack_type or "").split("_") if part
    ) or "Unclassified"


def friendly_for(attack_type):
    """Presentation info for one attack type.

    Returns {"name": proper technical name, "friendly": friendly
    title, "sentence": plain-language sentence}. Known types use the
    curated table; unknown types fall back to a title-cased name and
    the generic sentence — never raw underscores.
    """
    entry = ATTACK_INFO.get(attack_type or "")
    if entry is None:
        name = _title_case(attack_type)
        return {"name": name, "friendly": name, "sentence": _GENERIC_SENTENCE}
    name, friendly, sentence = entry
    return {"name": name, "friendly": friendly, "sentence": sentence}


def found_in_text(parameters):
    """'Found in the ...' line for a vuln's parameter list.

    [] -> "" (nothing to say); ["q"] -> "Found in the 'q' input
    field"; the path-injection pseudo-parameter reads as "the page
    address" instead of a raw 'path' token.
    """
    parts = []
    for param in parameters or []:
        if param == "path":
            parts.append("the page address")
        elif param:
            parts.append(f"the '{param}' input field")
    if not parts:
        return ""
    if len(parts) == 1:
        joined = parts[0]
    elif len(parts) == 2:
        joined = parts[0] + " and " + parts[1]
    else:
        joined = ", ".join(parts[:-1]) + " and " + parts[-1]
    return "Found in " + joined


def verdict_label(finding_status):
    """The verdict in words for a finding_status value."""
    return VERDICT_LABELS.get(finding_status or "", finding_status or "")


def confirmed_attack_names(items):
    """Proper technical names of the CONFIRMED attacks in ``items``.

    ``items`` is an iterable of dicts carrying ``attack_type`` and
    ``finding_status`` (raw findings or grouped vulns — both fit).
    Deduplicated by attack type, first-appearance order preserved, so
    the supervisor summary line ("Confirmed attacks: SQL Injection ·
    Cross-Site Scripting (XSS)") is stable and honest: Suspected and
    Informational findings never appear in it.
    """
    names = []
    seen = set()
    for item in items or []:
        if (item.get("finding_status") or "") != "Confirmed":
            continue
        attack = item.get("attack_type") or "None"
        if attack in seen:
            continue
        seen.add(attack)
        name = friendly_for(attack)["name"]
        # Variant spellings of one attack (SQL_Injection vs
        # SQL_Injection_Error) share a proper name — list it once.
        if name not in names:
            names.append(name)
    return names


def friendly_map():
    """JSON-ready copy of the whole table, for the live view's JS.

    Shape: {attack_type: {"name": ..., "friendly": ..., "sentence": ...}}
    plus a "verdicts" key with the status labels. Embedded in the
    results page so the in-progress rendering uses the exact same
    wording as the server-rendered completed view.
    """
    table = {
        attack: {"name": name, "friendly": friendly, "sentence": sentence}
        for attack, (name, friendly, sentence) in ATTACK_INFO.items()
    }
    table["verdicts"] = dict(VERDICT_LABELS)
    return table
