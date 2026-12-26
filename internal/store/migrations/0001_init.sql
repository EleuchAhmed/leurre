-- Everything that describes an event is sealed in details; only what
-- retention and filtering need is in plaintext (D31).
CREATE TABLE meta (
    name  TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT, -- never reused: it is in the associated data
    at      INTEGER NOT NULL,                  -- Unix time, milliseconds
    kind    TEXT NOT NULL,
    details BLOB NOT NULL
) STRICT;

CREATE INDEX events_at ON events (at);
CREATE INDEX events_kind ON events (kind, id);
