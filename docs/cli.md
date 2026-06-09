# Styx CLI

Two binaries:
- `styxd` — the daemon. Holds keys, runs the Tor onion service, manages sessions and relay queues.
- `styx` — a thin client that talks to `styxd` over a local socket. Holds no keys.

## Daemon

    styxd            run the daemon (foreground; --detach to background)
    styx stop        stop the daemon gracefully
    styx ps          active sessions, online contacts, your onion address, relay state

`styxd` is started explicitly. If a `styx` command needs the daemon and it is
not running, the command asks once before starting it:

    $ styx chat alice
    styxd is not running. Start it? [y/N]

## Setup & identity

    styx init                 first run — create your identity (RAM-only)
    styx init --persist       also enable encrypted-at-rest storage (asks for a passphrase)
    styx unlock [passphrase]  after a restart, decrypt the on-disk store
    styx id                   show your Styx ID and safety number
    styx invite               generate an invite (link + QR) to hand someone out of band

By default Styx is RAM-only — nothing about your identity or contacts touches
the disk. `styx init --persist` opts into encrypted-at-rest storage so they
survive a restart; see [storage.md](storage.md).

## Contacts

    styx add <invite>         add a contact from their invite (trust on first use)
    styx ls                   list contacts (Styx ID, petname, verified state)
    styx name <c> <petname>   set or change a local petname
    styx verify <c>           show the safety numbers to compare out of band
    styx verify <c> "<num>"   confirm: mark verified if the number matches
    styx rm <c>               remove a contact

A contact is added unverified. `styx verify <c>` shows the contact's safety
number alongside your own; compare it out of band with what the contact reads
from their own `styx id`, then run `styx verify <c> "<number>"` to mark them
verified. A contact stays "unverified" in `styx ls` until then (the safety
number proves the invite was untampered, not that it came from the right
person — only the out-of-band compare does that).

Invites are an opaque string for now (the `styx://invite/v1/...` form lands
later); hand the output of `styx invite` to your contact however you like.

## Talk (text)

    styx chat <c>             interactive session: live incoming + send. TTY only.
                              If stdin is piped, it points you to `styx msg`.
    styx msg <c> [text]       one-shot text. Reads stdin if no text:
                                  echo "hi" | styx msg alice

The first `styx msg` (or `styx chat`) to a contact you added establishes the
session over the relay; later messages reuse it. You must have at least one
relay configured (`styx relay add`). Messaging a contact who reached *you*
first works as soon as they have — their first message establishes the session
on this side. `styx chat` shows incoming messages as they arrive (it polls the
daemon); Ctrl-D leaves the chat.

## Files

    styx send <c> <file>      send a file (needs an established session)
    styx files                list received files (ref, name, size, sender)
    styx get <file-ref> [out] write a received file to disk (default: its name
                              in the current directory)

A file is split into fixed-size chunks and sent over the same encrypted session
as chat, so on the wire a transfer is indistinguishable from a long
conversation. Send a message to a contact first to establish the session, then
`styx send`. The recipient sees a "[file received]" note (e.g. in `styx chat`),
lists pending files with `styx files`, and saves one with `styx get <ref>`.
Received files live in RAM only and are lost if the daemon stops before you
`get` them.

## Relays

    styx relay ls             list configured relays
    styx relay add <onion>    add a relay
    styx relay rm <onion>     remove a relay

These manage which relays *you* use. To *run* a relay (it is just a `styxd` in
relay mode — untrusted, holds no keys, sees only opaque queue ids and fixed-size
frames):

    styxd --relay <bind-addr>     TCP, e.g. styxd --relay 127.0.0.1:9000
    styxd --relay onion           over a Tor onion service (needs --features tor)

The relay address you give to `styx relay add` selects the transport by its
form: a `host:port` dials TCP, a `<base32>.onion:port` dials over Tor. A `.onion`
relay never falls back to a clearnet path — if Tor is unavailable the dial fails
closed.

### Running over Tor (manual)

The onion path needs live Tor, so it is not exercised by the automated tests;
verify it by hand. Build with the feature and start a relay:

    cargo run -p styx-cli --features tor -- ...        # client commands
    cargo run -p styx-daemon --features tor --bin styxd -- --relay onion

`styxd --relay onion` prints its `<base32>.onion:9150` address once the service
publishes (this can take a minute). Then, on two machines (or two daemons on
different sockets), all using that same onion relay:

    styx relay add <relay>.onion:9150
    styx init
    styx invite                       # on B; hand the string to A out of band
    styx add <invite>                 # on A
    styx msg <contact> "hello"        # on A — bootstraps the session over Tor
    styx chat <contact>               # on B — watch it arrive

Notes:
- Tor bootstrap and descriptor publication are slow (tens of seconds to a
  minute). The first connection waits on rendezvous.
- The "post before the recipient's queue exists → `NoSuchQueue`" race from the
  TCP case is more pronounced over Tor; leave a longer pause after `invite`
  before the first `msg`.
- All parties must use the **same** relay (the one the invite names).

## Config

    styx config               show all settings
    styx config get <key>
    styx config set <key> <value>
    styx config edit          open the config in $EDITOR
    styx config unset <key>

Keys include: relays, cover-traffic rate, disappearing-message TTL, storage
mode (RAM-only | encrypted-at-rest), duress passphrase.

## Safety

    styx lock                 soft lock — clear the in-RAM key. On a persistent
                              node, reversible with `styx unlock`.
    styx duress [passphrase]  set/clear a duress passphrase (empty clears it).
                              Prompts if not given.
    styx burn [-f|--force]    kill switch — wipe everything. Irreversible.
                              Asks for confirmation; -f / --force skips it.

On an encrypted-at-rest node, `lock` drops the identity and keys from RAM (the
on-disk store stays) and `styx unlock` brings them back. On a RAM-only node
`lock` is just a soft flag — there is no passphrase to recover from, so it does
not discard the in-RAM identity.

`styx burn` deliberately destroys this device's identity and all local data: it
deletes the on-disk store and wipes the keys from RAM, then leaves you
uninitialized. It cannot be undone.

A **duress passphrase** is the coercion escape hatch. Set one with `styx duress`
on an encrypted-at-rest node. Then, if someone forces you to unlock, entering the
duress passphrase (instead of the real one) silently wipes the store and comes up
as a fresh, empty account — so it looks like you complied and simply have nothing
saved. The real passphrase still unlocks normally. (Recovering the duress
passphrase offline only lets an attacker trigger destruction, never read
anything.)

## Global flags

    --json            machine-readable output
    --socket <path>   daemon socket path
    -q / -v           quiet / verbose

## Misc

    styx version
    styx help [command]
    styx completions <shell>