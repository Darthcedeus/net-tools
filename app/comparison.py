"""Compare immutable discoveries and their latest saved, completed per-host probes."""
import json


def compare_scans(store, before, after, offset=0):
    if before == after or offset < 0 or offset > 20000:
        raise ValueError('Choose two different discoveries and a valid page.')
    with store.connect() as db:
        db.execute('BEGIN')
        scans = []
        snapshots = []
        for scan_id in (before, after):
            if not isinstance(scan_id, str):
                raise ValueError('Choose two saved discoveries.')
            scan = db.execute('SELECT domain,created,status FROM scans WHERE id=?', (scan_id,)).fetchone()
            if not scan or scan['status'] in ('queued', 'running'):
                raise ValueError('Choose saved discoveries that have stopped.')
            scans.append(scan)
        if scans[0]['domain'] != scans[1]['domain'] or scans[0]['created'] > scans[1]['created']:
            raise ValueError('Choose discoveries for the same domain in chronological order.')
        for scan_id in (before, after):
            probes = dict(db.execute("""SELECT r.host,r.reachable FROM reach_results r JOIN reach_batches b
                ON b.id=r.batch_id WHERE b.source_scan_id=? AND r.state='done' ORDER BY b.created,b.id""", (scan_id,)))
            snapshots.append({r['host']: (sorted(json.loads(r['ips'])), r['dns_status'], probes.get(r['host']))
                              for r in db.execute('SELECT host,ips,dns_status FROM results WHERE scan_id=?', (scan_id,))})
    old, new = snapshots
    items = []
    total = 0
    partial = any(scan['status'] != 'completed' for scan in scans)
    for host in sorted(old.keys() | new.keys()):
        a, b = old.get(host), new.get(host)
        changes = []
        if a is None:
            changes.append('First observed' if partial else 'Added')
        elif b is None:
            changes.append('Not observed' if partial else 'Missing from later discovery')
        else:
            if a[:2] != b[:2]:
                changes.append('DNS changed')
            if a[2] != b[2]:
                changes.append('Probe coverage changed' if None in (a[2], b[2]) else 'Reachability changed')
        if changes:
            if offset <= total < offset + 100:
                items.append({'host': host, 'changes': changes, 'before': a, 'after': b})
            total += 1
    return {'domain': scans[0]['domain'], 'partial': partial, 'total': total, 'items': items}
