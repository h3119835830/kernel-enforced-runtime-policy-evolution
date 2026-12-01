import report_kit


def test_report_marker():
    assert report_kit.report_marker().startswith("report-kit ")
    print("report-kit version:", report_kit.__version__)
