import unittest

from lib.nessus_file import parse_nessus, NessusFileError


class NessusParserTests(unittest.TestCase):
    def test_extracts_plugin_evidence_and_cve(self):
        xml = b'''<?xml version="1.0"?>
        <NessusClientData_v2><Report name="test">
          <ReportHost name="192.0.2.10"><HostProperties>
            <tag name="host-ip">192.0.2.10</tag>
          </HostProperties><ReportItem port="443" protocol="tcp" severity="3"
            pluginID="123" pluginName="TLS Test">
            <synopsis>Short summary</synopsis><description>Weak TLS</description>
            <solution>Update TLS</solution><plugin_output>Proof of finding</plugin_output>
            <cvss3_base_score>7.5</cvss3_base_score><cve>CVE-2025-0001</cve>
          </ReportItem></ReportHost></Report></NessusClientData_v2>'''
        finding = parse_nessus(xml)["findings"][0]
        self.assertEqual(finding["output"], "Proof of finding")
        self.assertEqual(finding["outputs"], {"192.0.2.10": "Proof of finding"})
        self.assertEqual(finding["cve"], "CVE-2025-0001")
        self.assertEqual(finding["host_count"], 1)
        self.assertEqual(finding["ports"], ["443 / tcp"])

    def test_preserves_plugin_output_for_each_affected_host(self):
        xml = b'''<?xml version="1.0"?>
        <NessusClientData_v2><Report name="multi-host">
          <ReportHost name="192.0.2.10"><HostProperties><tag name="host-ip">192.0.2.10</tag></HostProperties>
            <ReportItem port="443" protocol="tcp" severity="2" pluginID="456" pluginName="TLS Multi Host">
              <plugin_output>Evidence host one</plugin_output>
            </ReportItem>
          </ReportHost>
          <ReportHost name="192.0.2.11"><HostProperties><tag name="host-ip">192.0.2.11</tag></HostProperties>
            <ReportItem port="443" protocol="tcp" severity="2" pluginID="456" pluginName="TLS Multi Host">
              <plugin_output>Evidence host two</plugin_output>
            </ReportItem>
          </ReportHost>
        </Report></NessusClientData_v2>'''
        finding = parse_nessus(xml)["findings"][0]
        self.assertEqual(finding["host_count"], 2)
        self.assertEqual(finding["outputs"], {
            "192.0.2.10": "Evidence host one",
            "192.0.2.11": "Evidence host two",
        })

    def test_rejects_non_nessus_xml(self):
        with self.assertRaises(NessusFileError):
            parse_nessus(b"<root />")

    def test_rejects_doctype(self):
        with self.assertRaises(NessusFileError):
            parse_nessus(b'<!DOCTYPE foo [<!ENTITY x "bad">]><NessusClientData_v2/>')


if __name__ == "__main__":
    unittest.main()
