from telemetry.sniffer import Sniffer


def test_flushes_at_window_size_and_at_eof(tmp_path):
    log = tmp_path / "agent.log"
    log.write_text("aaaa\n" * 4)  # 20 chars
    windows = list(Sniffer(str(log), window_size=10).windows(follow=False))
    assert windows == ["aaaa\n" * 2, "aaaa\n" * 2]


def test_idle_flushes_partial_window(tmp_path):
    log = tmp_path / "agent.log"
    log.write_text("one\n")
    assert list(Sniffer(str(log), window_size=4096).windows(follow=False)) == ["one\n"]


def test_empty_source_yields_nothing(tmp_path):
    log = tmp_path / "agent.log"
    log.write_text("")
    assert list(Sniffer(str(log)).windows(follow=False)) == []
