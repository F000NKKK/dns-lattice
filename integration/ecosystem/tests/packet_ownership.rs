//! Cross-layer storage identity through canonical packet views.

use std::alloc::Layout;

use dns_lattice::model::{
    Class, Header, Message, MessageRef, Name, Opcode, Question, RData, Rcode, RecordType,
    ResourceRecord,
};
use ip_lattice_ipv4::Ipv4PacketRef;
use ip_lattice_ipv6::Ipv6PacketRef;
use link_lattice_ethernet::{EtherType, EthernetFrameRef};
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
    let bytes = owner.as_ref();
    let frame = EthernetFrameRef::parse(bytes).unwrap();
    assert_eq!(<[u8; 6]>::from(frame.destination()), [2, 0, 0, 0, 0, 1]);
    assert_eq!(<[u8; 6]>::from(frame.source()), [2, 0, 0, 0, 0, 2]);
    let encapsulated = frame.encapsulated().unwrap();
    let (link_len, ip_len) = if ipv6 { (18, 40) } else { (14, 20) };
    assert_eq!(encapsulated.payload().as_ptr(), bytes[link_len..].as_ptr());
    let transport = if ipv6 {
        assert_eq!(encapsulated.ether_type(), EtherType::IPV6);
        assert_eq!(encapsulated.tags().len(), 1);
        let ip = Ipv6PacketRef::parse(encapsulated.payload()).unwrap();
        let upper = ip.upper_layer().unwrap();
        assert_eq!(upper.protocol(), 17);
        upper.payload()
    } else {
        assert_eq!(encapsulated.ether_type(), EtherType::IPV4);
        let ip = Ipv4PacketRef::parse(encapsulated.payload()).unwrap();
        assert!(!ip.is_fragmented());
        assert_eq!(ip.protocol(), 17);
        ip.payload()
    };
    assert_eq!(transport.as_ptr(), bytes[link_len + ip_len..].as_ptr());
    let udp = UdpDatagramRef::parse(transport).unwrap();
    assert_eq!(udp.destination_port(), 53);
    let dns_offset = link_len + ip_len + 8;
    assert_eq!(udp.payload().as_ptr(), bytes[dns_offset..].as_ptr());
    let dns = MessageRef::parse(udp.payload()).unwrap();
    assert_eq!(dns.bytes().as_ptr(), bytes[dns_offset..].as_ptr());
    assert_eq!(dns.header().id, 7);
    let record = dns.answers().next().unwrap();
    assert_eq!(record.rdata(), &[192, 0, 2, 1]);
    assert_eq!(
        record.rdata().as_ptr(),
        bytes[dns_offset + record.rdata_offset()..].as_ptr()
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
        assert_eq!(owner.as_ref().as_ptr(), address);
        assert!(pool.try_borrow().is_err());
        drop(owner);
        assert_eq!(pool.try_borrow().unwrap().as_ref().as_ptr(), address);
    }
}
