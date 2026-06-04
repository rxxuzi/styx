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

    styx init                 first run — create your identity and local store
    styx id                   show your Styx ID and safety number
    styx invite               generate an invite (link + QR) to hand someone out of band

## Contacts

    styx add <invite>         add a contact from their invite
    styx ls                   list contacts (petname, online state)
    styx name <c> <petname>   set or change a local petname
    styx verify <c>           show / compare the safety number
    styx rm <c>               remove a contact

## Talk (text)

    styx chat <c>             interactive session: live incoming + send. TTY only.
                              If stdin is piped, it points you to `styx msg`.
    styx msg <c> [text]       one-shot text. Reads stdin if no text:
                                  echo "hi" | styx msg alice

## Files

    styx send <c> <file>      send a file
    styx get <file-ref> [out] download a received file

## Relays

    styx relay ls             list configured relays
    styx relay add <onion>    add a relay
    styx relay rm <onion>     remove a relay

## Config

    styx config               show all settings
    styx config get <key>
    styx config set <key> <value>
    styx config edit          open the config in $EDITOR
    styx config unset <key>

Keys include: relays, cover-traffic rate, disappearing-message TTL, storage
mode (RAM-only | encrypted-at-rest), duress passphrase.

## Safety

    styx lock                 soft lock — clear the in-RAM key. Reversible with the passphrase.
    styx burn [-f|--force]    kill switch — crypto-shred everything. Irreversible.
                              Asks for confirmation; -f / --force skips it.

The CLI `burn` is for deliberately destroying this device's identity. The real
panic path is a hotkey inside `styx chat` plus a duress passphrase (entering the
duress passphrase silently triggers a full burn). `lock` is the reversible step
before it.

## Global flags

    --json            machine-readable output
    --socket <path>   daemon socket path
    -q / -v           quiet / verbose

## Misc

    styx version
    styx help [command]
    styx completions <shell>