use super::*;

/// Answers the first query, then reads and ignores everything.
fn blackhole_after_one() -> Script {
    script(|_, mut s| async move {
        if let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
        while read_query(&mut s).await.is_some() {}
    })
}

#[tokio::test(start_paused = true)]
async fn a_timeout_is_not_retried_and_keeps_the_connection() {
    let h = harness(PoolConfig::new(), blackhole_after_one());
    h.ask("a.example").await.unwrap();
    let started = Instant::now();
    let err = h.ask("b.example").await.unwrap_err();
    assert_eq!(err, Error::Timeout);
    assert_eq!(
        started.elapsed(),
        READ_TIMEOUT,
        "one read timeout, as before"
    );
    let stats = h.stats();
    assert_eq!(stats.retries(), 0);
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.connections_open(), 1);
}

#[tokio::test(start_paused = true)]
async fn three_timeouts_in_a_row_mark_the_connection_dead() {
    let h = harness(PoolConfig::new(), blackhole_after_one());
    h.ask("a.example").await.unwrap();
    for _ in 0..3 {
        assert_eq!(h.ask("x.example").await.unwrap_err(), Error::Timeout);
    }
    let stats = h.stats();
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(stats.connections_open(), 0);
    // The next query gets a new connection (which blackholes after one
    // answer, so it succeeds exactly once).
    h.ask("y.example").await.unwrap();
    assert_eq!(h.stats().connections_opened(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_never_completes_times_out_at_the_deadline() {
    struct Hang;
    impl StreamOpen for Hang {
        type Stream = DuplexStream;
        async fn open(&self) -> Result<DuplexStream> {
            std::future::pending().await
        }
    }
    let pool = StreamPool::new(
        PoolConfig::new(),
        Hang,
        READ_TIMEOUT,
        Duration::from_secs(5),
        "tcp",
        "192.0.2.1:53",
    );
    let started = Instant::now();
    let err = pool.query(&query_for("a.example")).await.unwrap_err();
    assert_eq!(err, Error::Timeout);
    assert_eq!(started.elapsed(), Duration::from_secs(5));
}

// ---- validation -----------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_answer_with_an_unknown_id_is_dropped_and_the_query_times_out() {
    let wrong_id = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            let mut answer = answer_to(&q);
            answer.header.id = q.header.id.wrapping_add(1);
            write_message(&mut s, &answer).await;
        }
    });
    let h = harness(PoolConfig::new(), wrong_id);
    let err = h.ask("a.example").await.unwrap_err();
    assert_eq!(err, Error::Timeout);
    let stats = h.stats();
    assert_eq!(stats.unsolicited(), 1);
    assert_eq!(stats.connections_open(), 1, "one stray frame is tolerated");
}

#[tokio::test(start_paused = true)]
async fn an_answer_to_another_question_fails_only_that_caller() {
    let wrong_question = script(|_, mut s| async move {
        let mut first = true;
        while let Some(q) = read_query(&mut s).await {
            let mut answer = answer_to(&q);
            if first {
                first = false;
                answer.questions[0].name = Name::from_ascii("other.example").unwrap();
            }
            write_message(&mut s, &answer).await;
        }
    });
    let h = harness(PoolConfig::new(), wrong_question);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    h.ask("b.example").await.expect("the connection is intact");
    assert_eq!(h.stats().connections_opened(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_without_the_qr_bit_is_rejected() {
    let reflect = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &q).await;
        }
    });
    let h = harness(PoolConfig::new(), reflect);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_answer_fails_only_its_query_with_a_transport_error_and_closes() {
    // The server echoes the wire id it received, with a body too short
    // to be a DNS message (a 5-byte frame).
    let garbage = script(|_, mut s| async move {
        if let Some(q) = read_query(&mut s).await {
            let id = q.header.id.to_be_bytes();
            let _ = s.write_all(&[0, 5, id[0], id[1], 0, 0, 0]).await;
        }
        while read_query(&mut s).await.is_some() {}
    });
    let h = harness(PoolConfig::new(), garbage);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    assert_eq!(h.stats().retries(), 0, "decode errors are never retried");
    assert_eq!(h.stats().connections_open(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_bystander_of_an_undecodable_answer_is_retried_on_a_new_connection() {
    // Connection 0 answers one query, then reads two more and answers the
    // first of them with garbage. Later connections answer normally.
    let garbage = script(|_, mut s| async move {
        if let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
        let (Some(x), Some(_y)) = (read_query(&mut s).await, read_query(&mut s).await) else {
            return;
        };
        let id = x.header.id.to_be_bytes();
        let _ = s.write_all(&[0, 5, id[0], id[1], 0, 0, 0]).await;
        while read_query(&mut s).await.is_some() {}
    });
    let good = echo();
    let h = harness(
        PoolConfig::new().max_connections(1),
        script(move |i, s| if i == 0 { garbage(i, s) } else { good(i, s) }),
    );
    h.ask("warm.example").await.unwrap();
    let x = tokio::spawn({
        let pool = Arc::clone(&h.pool);
        async move { pool.query(&query_for("x.example")).await }
    });
    // Let the first spawned query register before the second.
    settle().await;
    let y = tokio::spawn({
        let pool = Arc::clone(&h.pool);
        async move { pool.query(&query_for("y.example")).await }
    });
    let x = x.await.unwrap().unwrap_err();
    assert!(
        matches!(x, Error::Transport(_)),
        "the offender gets a transport error: {x:?}"
    );
    let y = y
        .await
        .unwrap()
        .expect("the bystander is retried and answered");
    assert_eq!(y.questions, query_for("y.example").questions);
    let stats = h.stats();
    assert_eq!(stats.retries(), 1, "only the bystander is retried");
    assert_eq!(stats.connections_opened(), 2);
    assert_eq!(stats.closed_error(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_frame_too_short_for_an_id_gives_every_query_a_connection_error() {
    let tiny = script(|_, mut s| async move {
        let _ = read_query(&mut s).await;
        let _ = s.write_all(&[0, 1, 7]).await;
        while read_query(&mut s).await.is_some() {}
    });
    let h = harness(PoolConfig::new(), tiny);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    assert_eq!(h.stats().connections_open(), 0);
}

// ---- unsolicited frames -----------------------------------------------------

#[tokio::test(start_paused = true)]
async fn orphaned_queries_buy_credit_for_late_answers_that_were_evicted() {
    // 20 queries are cancelled, their tombstones expire, and only then
    // does the server answer all of them: 20 unknown frames, more than
    // the base allowance of 16, with no answer to a pending query in
    // between. Each orphaning added one credit, so the connection lives.
    let late = script(|_, mut s| async move {
        let mut queries = Vec::new();
        for _ in 0..20 {
            match read_query(&mut s).await {
                Some(q) => queries.push(q),
                None => return,
            }
        }
        sleep(Duration::from_secs(4)).await;
        for q in &queries {
            write_message(&mut s, &answer_to(q)).await;
        }
        while let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
    });
    let h = harness(PoolConfig::new().max_connections(1), late);
    let cancelled: Vec<_> = (0..20)
        .map(|i| {
            let pool = Arc::clone(&h.pool);
            tokio::spawn(tokio::time::timeout(
                Duration::from_millis(100),
                async move { pool.query(&query_for(&format!("o{i}.example"))).await },
            ))
        })
        .collect();
    for handle in cancelled {
        assert!(handle.await.unwrap().is_err(), "dropped mid-flight");
    }
    advance(Duration::from_secs(3)).await; // past the tombstone lifetime
    let live = h
        .ask("live.example")
        .await
        .expect("the connection survives");
    assert_eq!(live.questions, query_for("live.example").questions);
    let stats = h.stats();
    assert_eq!(stats.unsolicited(), 20);
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.closed_error(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_retry_never_lands_on_another_stale_connection() {
    // Every connection answers one query and hangs up on the second.
    // Connection 2 and later answer normally.
    let once = close_on_query(1);
    let good = echo();
    let h = harness(
        PoolConfig::new().max_connections(2).max_in_flight(1),
        script(move |i, s| if i < 2 { once(i, s) } else { good(i, s) }),
    );
    // Two concurrent queries open two connections, each answers once.
    let (a, b) = tokio::join!(h.ask("a.example"), h.ask("b.example"));
    a.unwrap();
    b.unwrap();
    assert_eq!(h.stats().connections_opened(), 2);
    // The next query hits a connection that closes; the retry must go to
    // a new connection rather than the other (equally stale) one.
    let answer = h.ask("c.example").await.expect("the retry succeeds");
    assert_eq!(answer.questions, query_for("c.example").questions);
    let stats = h.stats();
    assert_eq!(stats.retries(), 1);
    assert_eq!(stats.connections_opened(), 3);
}

#[tokio::test(start_paused = true)]
async fn more_than_sixteen_unsolicited_frames_in_a_row_close_the_connection() {
    let flood = script(|_, mut s| async move {
        if let Some(q) = read_query(&mut s).await {
            // Junk ids never match a pending query: the only pending id is q's.
            for k in 1..=17u16 {
                let mut junk = answer_to(&q);
                junk.header.id = q.header.id.wrapping_add(k);
                write_message(&mut s, &junk).await;
            }
        }
        while read_query(&mut s).await.is_some() {}
    });
    let h = harness(PoolConfig::new(), flood);
    let err = h.ask("a.example").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
    let stats = h.stats();
    assert_eq!(stats.unsolicited(), 17);
    assert_eq!(stats.closed_error(), 1);
    assert_eq!(stats.connections_open(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_unsolicited_allowance_is_refilled_by_answers_and_is_not_cumulative() {
    // Ten stray frames before every answer: 50 in total over five
    // queries, never more than ten in a row.
    let noisy = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            for k in 1..=10u16 {
                let mut junk = answer_to(&q);
                junk.header.id = q.header.id.wrapping_add(k);
                write_message(&mut s, &junk).await;
            }
            write_message(&mut s, &answer_to(&q)).await;
        }
    });
    let h = harness(PoolConfig::new(), noisy);
    for i in 0..5 {
        h.ask(&format!("n{i}.example")).await.unwrap();
    }
    let stats = h.stats();
    assert_eq!(stats.unsolicited(), 50);
    assert_eq!(stats.connections_opened(), 1, "the connection survived");
    assert_eq!(stats.closed_error(), 0);
}

// ---- cancellation -----------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_cancelled_query_does_not_disturb_the_connection_or_the_next_query() {
    // Reads two queries, answers the second first and the first late.
    let late = script(|_, mut s| async move {
        let Some(first) = read_query(&mut s).await else {
            return;
        };
        let Some(second) = read_query(&mut s).await else {
            return;
        };
        write_message(&mut s, &answer_to(&second)).await;
        sleep(Duration::from_secs(1)).await;
        write_message(&mut s, &answer_to(&first)).await;
        while let Some(q) = read_query(&mut s).await {
            write_message(&mut s, &answer_to(&q)).await;
        }
    });
    let h = harness(PoolConfig::new().max_connections(1), late);
    let cancelled = tokio::time::timeout(Duration::from_millis(100), h.ask("a.example")).await;
    assert!(cancelled.is_err(), "the first call is dropped mid-flight");
    assert_eq!(h.stats().in_flight(), 0, "the lease was released");

    let answer = h.ask("b.example").await.unwrap();
    assert_eq!(answer.questions, query_for("b.example").questions);
    // The late answer to the cancelled query lands on its orphan, not on
    // a new query and not as an unsolicited frame.
    advance(Duration::from_secs(2)).await;
    settle().await;
    let again = h.ask("c.example").await.unwrap();
    assert_eq!(again.questions, query_for("c.example").questions);
    let stats = h.stats();
    assert_eq!(stats.unsolicited(), 0);
    assert_eq!(stats.connections_opened(), 1);
    assert_eq!(stats.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn answers_to_evicted_orphans_never_close_a_healthy_connection() {
    // Two slots. Each round: cancel A and B (two orphans), then C evicts
    // A's orphan, and the server finally answers A, B and C in order, so
    // A's answer is unsolicited. Forty rounds exceed the allowance of 16.
    let three_then_answer = script(|_, mut s| async move {
        loop {
            let mut batch = Vec::new();
            for _ in 0..3 {
                let Some(q) = read_query(&mut s).await else {
                    return;
                };
                batch.push(q);
            }
            for q in &batch {
                write_message(&mut s, &answer_to(q)).await;
            }
        }
    });
    let h = harness(
        PoolConfig::new().max_connections(1).max_in_flight(2),
        three_then_answer,
    );
    for round in 0..40 {
        for name in ["a.example", "b.example"] {
            let r = tokio::time::timeout(Duration::from_millis(10), h.ask(name)).await;
            assert!(r.is_err(), "round {round}: {name} stays unanswered");
        }
        let answer = h.ask("c.example").await.expect("C is answered");
        assert_eq!(answer.questions, query_for("c.example").questions);
    }
    let stats = h.stats();
    assert_eq!(stats.connections_opened(), 1, "{stats:?}");
    assert_eq!(stats.closed_error(), 0);
    assert!(stats.unsolicited() >= 17, "{stats:?}");
}

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_closes_the_connection_and_ends_its_tasks() {
    let closed = Arc::new(AtomicBool::new(false));
    let closed_in_script = Arc::clone(&closed);
    let watch_close = script(move |_, mut s| {
        let closed = Arc::clone(&closed_in_script);
        async move {
            while let Some(q) = read_query(&mut s).await {
                write_message(&mut s, &answer_to(&q)).await;
            }
            closed.store(true, Ordering::SeqCst);
        }
    });
    let h = harness(PoolConfig::new(), watch_close);
    h.ask("a.example").await.unwrap();
    assert!(!closed.load(Ordering::SeqCst));
    drop(h);
    settle().await;
    assert!(closed.load(Ordering::SeqCst), "the server saw the close");
    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        0,
        "no reader, writer, janitor or connect task is left"
    );
}

// ---- idle and lifetime ------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_closed_and_a_later_query_reconnects() {
    let h = harness(
        PoolConfig::new().idle_timeout(Duration::from_secs(20)),
        echo(),
    );
    h.ask("a.example").await.unwrap();
    advance(Duration::from_secs(19)).await;
    settle().await;
    assert_eq!(h.stats().connections_open(), 1);
    advance(Duration::from_secs(2)).await;
    settle().await;
    let stats = h.stats();
    assert_eq!(stats.connections_open(), 0);
    assert_eq!(stats.closed_idle(), 1);
    h.ask("b.example").await.unwrap();
    assert_eq!(h.stats().connections_opened(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_connection_past_its_lifetime_is_rotated_without_a_failed_query() {
    let h = harness(
        PoolConfig::new()
            .max_connections(1)
            .max_lifetime(Some(Duration::from_secs(3))),
        echo(),
    );
    for i in 0..10 {
        h.ask(&format!("r{i}.example"))
            .await
            .expect("no failed query");
        advance(Duration::from_millis(700)).await;
        settle().await;
    }
    let stats = h.stats();
    assert!(stats.connections_opened() >= 2, "{stats:?}");
    assert!(stats.closed_lifetime() >= 1, "{stats:?}");
    assert_eq!(stats.retries(), 0);
}

// ---- frame assembly ---------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn frames_split_across_reads_and_coalesced_in_one_read_are_assembled() {
    let dribble = script(|_, mut s| async move {
        let Some(q1) = read_query(&mut s).await else {
            return;
        };
        let Some(q2) = read_query(&mut s).await else {
            return;
        };
        // Both answers in one burst, written a byte at a time and then
        // together.
        let mut bytes = Vec::new();
        for q in [&q2, &q1] {
            let payload = answer_to(q).encode().unwrap();
            bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&payload);
        }
        let (head, tail) = bytes.split_at(5);
        for byte in head {
            let _ = s.write_all(&[*byte]).await;
            tokio::task::yield_now().await;
        }
        let _ = s.write_all(tail).await;
        while read_query(&mut s).await.is_some() {}
    });
    let h = harness(PoolConfig::new().max_connections(1), dribble);
    let (a, b) = tokio::join!(h.ask("a.example"), h.ask("b.example"));
    assert_eq!(a.unwrap().questions, query_for("a.example").questions);
    assert_eq!(b.unwrap().questions, query_for("b.example").questions);
}

#[test]
fn the_wire_id_sits_in_the_first_two_bytes_of_an_encoded_message() {
    let query = query_for("a.example");
    let mut frame = encode_frame(&query).unwrap();
    let address = frame.as_ptr();
    let len = frame.len() - 2;
    set_wire_id(&mut frame, 0xBEEF);
    assert_eq!(frame.as_ptr(), address);
    assert_eq!(&frame[..2], &(len as u16).to_be_bytes());
    let decoded = Message::decode(&frame[2..]).unwrap();
    assert_eq!(decoded.header.id, 0xBEEF);
    assert_eq!(decoded.questions, query.questions);
}

#[tokio::test(start_paused = true)]
async fn the_largest_answer_a_frame_can_carry_is_read_whole() {
    // An answer close to 64 KiB: many A records.
    let big = script(|_, mut s| async move {
        while let Some(q) = read_query(&mut s).await {
            let mut answer = answer_to(&q);
            answer.answers = (0..2400u32)
                .map(|i| dns_lattice_model::ResourceRecord {
                    name: Name::from_ascii("a.example").unwrap(),
                    rtype: RecordType::A,
                    class: Class::In,
                    ttl: 60,
                    rdata: dns_lattice_model::RData::A(std::net::Ipv4Addr::from(i)),
                })
                .collect();
            write_message(&mut s, &answer).await;
        }
    });
    let h = harness(PoolConfig::new(), big);
    let answer = h.ask("a.example").await.unwrap();
    assert_eq!(answer.answers.len(), 2400);
}
