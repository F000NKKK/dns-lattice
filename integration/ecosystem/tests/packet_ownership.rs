//! Cross-layer storage identity through canonical packet views.

use std::alloc::Layout;

use dns_lattice::model::{
    Class, Header, Message, MessageRef, Name, Opcode, Question, RData, Rcode, RecordType,
    ResourceRecord,
};
use ip_lattice::{IpPacket, IpPacketRef};
use link_lattice_ethernet::{EtherType, EthernetFrame};
use mem_materia::{Buffer, native::SlabPool};
use transport_lattice_udp::UdpDatagramRef;

fn response() -> Message {
    Message {
        header: Header {
            id: 7,
            qr: true,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
        questions: vec![Question {
            name: Name::from_ascii("example.com").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![ResourceRecord {
            name: Name::from_ascii("example.com").unwrap(),
            rtype: RecordType::A,
            class: Class::In,
            ttl: 60,
            rdata: RData::A("192.0.2.1".parse().unwrap()),
        }],
        authorities: vec![],
        additionals: vec![],
    }
}

fn inspect<B: AsRef<[u8]>>(owner: Buffer<B>, ipv6: bool) -> Buffer<B> {
    let base = owner.as_ref().as_ptr();
    let frame = EthernetFrame::from_owner(owner)
        .unwrap_or_else(|(error, _)| panic!("invalid frame: {error}"));
    let view = frame.view().unwrap();
    assert_eq!(view.destination_bytes(), &[2, 0, 0, 0, 0, 1]);
    assert_eq!(view.destination_bytes().as_ptr(), base);
    assert_eq!(view.source_bytes(), &[2, 0, 0, 0, 0, 2]);
    assert_eq!(view.source_bytes().as_ptr(), base.wrapping_add(6));
    let encapsulated = view.encapsulated().unwrap();
    let (link_len, ip_len) = if ipv6 { (18, 40) } else { (14, 20) };
    assert_eq!(encapsulated.payload().as_ptr(), base.wrapping_add(link_len));
    assert_eq!(
        encapsulated.ether_type(),
        if ipv6 { EtherType::IPV6 } else { EtherType::IPV4 }
    );
    assert_eq!(encapsulated.tags().len(), if ipv6 { 1 } else { 0 });
    let network_len = encapsulated.payload().len();

    // Move the original Materia owner out of the frame and narrow its
    // visible range; do not allocate another packet or copy payload bytes.
    let mut owner = frame.into_owner();
    owner.retain(link_len..link_len + network_len).unwrap();
    let packet = IpPacket::from_owner(owner)
        .unwrap_or_else(|(error, _)| panic!("invalid IP packet: {error}"));
    let view = packet.view().unwrap();
    assert_eq!(view.bytes().as_ptr(), base.wrapping_add(link_len));
    let transport = match (&view, ipv6) {
        (IpPacketRef::V6(ip), true) => {
            let upper = ip.upper_layer().unwrap();
            assert_eq!(upper.protocol(), 17);
            upper.payload()
        }
        (IpPacketRef::V4(ip), false) => {
            assert!(!ip.is_fragmented());
            assert_eq!(ip.protocol(), 17);
            ip.payload()
        }
        _ => panic!("unexpected IP version"),
    };
    assert_eq!(transport.as_ptr(), base.wrapping_add(link_len + ip_len));
    let transport_len = transport.len();

    let mut owner = packet.into_owner();
    owner.retain(ip_len..ip_len + transport_len).unwrap();
    let udp = UdpDatagramRef::parse(owner.as_ref()).unwrap();
    assert_eq!(udp.destination_port(), 53);
    let dns_offset = link_len + ip_len + 8;
    assert_eq!(udp.payload().as_ptr(), base.wrapping_add(dns_offset));
    let dns_len = udp.payload().len();

    owner.retain(8..8 + dns_len).unwrap();
    let dns = MessageRef::parse(owner.as_ref()).unwrap();
    assert_eq!(dns.bytes().as_ptr(), base.wrapping_add(dns_offset));
    assert_eq!(dns.header().id, 7);
    let record = dns.answers().next().unwrap();
    assert_eq!(record.rdata(), &[192, 0, 2, 1]);
    assert_eq!(
        record.rdata().as_ptr(),
        base.wrapping_add(dns_offset + record.rdata_offset())
    );
    owner
}

#[test]
fn ethernet_ipv4_and_vlan_ipv6_dns_share_one_materia_slot() {
    let pool = SlabPool::new(Layout::from_size_align(2048, 64).unwrap(), 1).unwrap();
    let initial = pool.try_borrow().unwrap();
    let address = initial.as_ref().as_ptr();
    drop(initial);
    let message = response();
    for ipv6 in [false, true] {
        let mut lease = pool.try_borrow().unwrap();
        let bytes = lease.as_mut();
        let (link_len, ip_len) = if ipv6 { (18, 40) } else { (14, 20) };
        let udp_offset = link_len + ip_len;
        let dns_offset = udp_offset + 8;
        bytes[..dns_offset].fill(0);
        let dns_len = message.encode_into_slice(&mut bytes[dns_offset..]).unwrap();
        let udp_len = (dns_len + 8) as u16;
        bytes[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        bytes[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        if ipv6 {
            bytes[12..18].copy_from_slice(&[0x81, 0, 0, 1, 0x86, 0xdd]);
            bytes[link_len] = 0x60;
            bytes[link_len + 4..link_len + 6].copy_from_slice(&udp_len.to_be_bytes());
            bytes[link_len + 6] = 17;
            bytes[link_len + 7] = 64;
        } else {
            bytes[12..14].copy_from_slice(&[8, 0]);
            bytes[link_len] = 0x45;
            bytes[link_len + 2..link_len + 4]
                .copy_from_slice(&(udp_len + 20).to_be_bytes());
            bytes[link_len + 8] = 64;
            bytes[link_len + 9] = 17;
        }
        bytes[udp_offset..udp_offset + 2].copy_from_slice(&12345u16.to_be_bytes());
        bytes[udp_offset + 2..udp_offset + 4].copy_from_slice(&53u16.to_be_bytes());
        bytes[udp_offset + 4..udp_offset + 6].copy_from_slice(&udp_len.to_be_bytes());

        let mut owner = Buffer::new(lease);
        owner.retain(0..dns_offset + dns_len).unwrap();
        assert_eq!(owner.as_ref().as_ptr(), address);
        let owner = inspect(owner, ipv6);
        assert_eq!(owner.as_ref().as_ptr(), address.wrapping_add(dns_offset));
        assert_eq!(owner.range(), dns_offset..dns_offset + dns_len);
        assert!(pool.try_borrow().is_err());
        let (lease, range) = owner.into_parts();
        assert_eq!(lease.as_ref().as_ptr(), address);
        assert_eq!(range, dns_offset..dns_offset + dns_len);
        assert!(pool.try_borrow().is_err());
        drop(lease);
        let returned = pool.try_borrow().unwrap();
        assert_eq!(returned.as_ref().as_ptr(), address);
    }
}

#[test]
fn rejected_ip_packet_returns_the_same_live_slot() {
    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_borrow().unwrap();
    let address = lease.as_ref().as_ptr();
    lease.as_mut()[..15].fill(0);
    lease.as_mut()[12..14].copy_from_slice(&[8, 0]);
    lease.as_mut()[14] = 0x45;
    let mut owner = Buffer::new(lease);
    owner.retain(0..15).unwrap();

    let frame = EthernetFrame::from_owner(owner)
        .unwrap_or_else(|(error, _)| panic!("invalid frame: {error}"));
    let mut owner = frame.into_owner();
    owner.retain(14..15).unwrap();
    let Err((ip_lattice::PacketError::V4(_), owner)) = IpPacket::from_owner(owner) else {
        panic!("truncated IPv4 must return the original owner");
    };
    assert_eq!(owner.range(), 14..15);
    assert_eq!(owner.as_ref().as_ptr(), address.wrapping_add(14));
    assert!(pool.try_borrow().is_err());
    drop(owner);
    let returned = pool.try_borrow().unwrap();
    assert_eq!(returned.as_ref().as_ptr(), address);
}
