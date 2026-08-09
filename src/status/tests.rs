use super::*;
use std::collections::HashSet;

#[test]
fn seconds_until_unban_remaining_and_overdue() {
    assert_eq!(seconds_until_unban(1_000, 900), 100);
    assert_eq!(seconds_until_unban(1_000, 1_000), 0);
    assert_eq!(seconds_until_unban(1_000, 1_050), 0);
}

#[test]
fn write_active_tsv_shape() {
    let rows = vec![
        LedgerRow {
            ipv4: 0xc000_0201, // 192.0.2.1
            violations_count: 2,
            ban_clock: 100,
        },
        LedgerRow {
            ipv4: 0xc000_0202,
            violations_count: 1,
            ban_clock: 200,
        },
    ];
    let mut buf = Vec::new();
    write_active_rows(&mut buf, &rows, 90, "%s").unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert_eq!(
        text,
        "IPv4\tViolations\tUnban at\tUnban in\n192.0.2.1\t2\t100\t10\n192.0.2.2\t1\t200\t110\n"
    );
}

#[test]
fn write_history_uses_negated_clock() {
    let rows = vec![LedgerRow {
        ipv4: 0x7f00_0001,
        violations_count: 3,
        ban_clock: -1_700_000_000,
    }];
    let mut buf = Vec::new();
    write_history_rows(&mut buf, &rows, "%s").unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert!(text.contains("127.0.0.1\t3\t1700000000\n"), "{text}");
}

#[test]
fn missing_element_ips_filters_present() {
    let rows = vec![
        LedgerRow {
            ipv4: 1,
            violations_count: 1,
            ban_clock: 10,
        },
        LedgerRow {
            ipv4: 2,
            violations_count: 1,
            ban_clock: 20,
        },
    ];
    let mut elements = HashSet::new();
    elements.insert(1);
    assert_eq!(missing_element_ips(&rows, &elements), vec![2]);
}
