---
title: "Validator Keys: One Node at a Time"
last_updated: 2027-01-02
tags:
  - operations
  - key-management
  - validator
---

# Validator Keys: One Node at a Time

Never let two running nodes sign with the same keys. Verity's post-quantum keys are made of
one-time keys: each may sign one message, and after a second one anyone can forge with it. With
BLS keys on the beacon chain the validator is slashed instead. A node keeps to this by itself,
but it knows nothing of a second node.

## What Verity locks

At startup a node locks what it signs with, and it stops when a lock is taken:

```text
verity stopped with an error error=… is locked by another process that signs with these keys; …
```

| Node | Locked | So these cannot run together |
|---|---|---|
| `verity beacon` | the `--validator-keys` file, and `<record>.lock` beside the `--slashing-protection` record | two nodes with the same keys file or the same record |
| `verity` (lean) | the public key files (`hash-sig-keys/validator_<i>_*_pk.ssz`) of the node's own validators | two nodes with the same validator. Nodes with different validators can share the directory |

- The lock belongs to the process. It is gone when the process is, after a crash or `kill -9`
  too, and there is nothing to clean up.
- Leave `<record>.lock` where it is. It is always there, held or not. Who deletes it while a node
  runs lets a second one start.
- Reading is enough to lock a local file. A `<record>.lock` that another user made, or a run as
  root, does not have to be removed or handed over.
- Containers on one host that mount the same volume or directory see each other's locks. Keys
  that are copied into an image are a copy in each container, and are not protected.

## Where the lock does not reach

**Keep the keys and the record on a local disk.** On a network file system it depends on the
mount whether another machine sees the lock:

- **The file system has no locks, or its lock service does not answer.** The node stops with
  `cannot lock …`. No option turns this off: move the files to a local disk.
- **NFS mounted with `nolock` or `local_lock=flock` (or `all`)** keeps locks within one machine.
  The node starts and cannot tell. The same can hold for other network and FUSE file systems.
- **NFS gives an exclusive lock only to who may write.** Keys that are mounted read-only from NFS
  are refused.

The lock also does nothing about a copy of the files, a restored backup or snapshot, or another
client that uses the same keys. Lean clients and validator-key generators do not look at it.

## Moving keys to another machine

The danger is a record that is older than the last signature: a node that starts from it signs
again with one-time keys that are used up, and no lock can see that. So the order matters:

1. Stop the old node and make sure that it stays stopped, its restart policy or service included.
2. Only then copy the keys file and the record (`<keys>.protection` by default) together. A record
   copied while the node ran is too old.
3. Remove both from the old machine, so that nothing there can start with them again.
4. Start the new node with the same `--xmss-leaves` and `--vrf-slots`.

Going back is another move: copy the record back, and do not use the one that was left there. The
same holds for a backup or a VM snapshot: keep the keys in it, not the record.

When the newest record is lost, `--xmss-first-leaf` has to name a leaf above every one that has
signed; the last number of each line in an old record is only where they stood then. If you cannot
name one, do not use the keys again. A node that starts without a record, or with one that lacks
some of its post-quantum keys, signs from their first leaf on and warns once:

```text
WARN the record has nothing of these leanXMSS keys: they sign from their first leaf on. … record=…
```

That is right for new keys. For any other, stop the node at once.

A lean node has no record, and its keys sign once per slot: stop the old node, copy the key
directory, and start the new one in a later slot, with both clocks right.
