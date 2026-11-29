import unittest
from main import parse_report
XML=b'''<feedback><report_metadata><org_name>Example</org_name><report_id>42</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>example.test</domain></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>3</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf><header_from>example.test</header_from></policy_evaluated></row><auth_results><dkim><result>pass</result></dkim><spf><result>fail</result></spf></auth_results></record></feedback>'''
class Tests(unittest.TestCase):
 def test_report_totals_and_auth(self):
  x=parse_report(XML); self.assertEqual(x['message_count'],3); self.assertEqual(x['domain'],'example.test'); self.assertEqual(x['records'][0]['dkim'],'pass')
if __name__=='__main__': unittest.main()
