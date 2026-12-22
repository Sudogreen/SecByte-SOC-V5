import unittest
from mac_security import project

class ProjectTests(unittest.TestCase):
    def row(self, proc, message, **extra):
        return dict(processImagePath='/usr/bin/'+proc, eventMessage=message, timestamp='2026-12-13 18:00:00.123456+0000', processID=1, threadID=2, machTimestamp=3, **extra)
    def test_sudo_minimization(self):
        r=project(self.row('sudo','privateuser ; COMMAND=/private/path'))
        self.assertEqual(r['kind'],'sudo_activity')
        self.assertEqual(set(r),{'kind','id','timestamp'})
        self.assertNotIn('private',str(r))
    def test_mac_sudo_init(self):
        row = self.row('sudo', 'Reading config')
        r = project(row)
        self.assertEqual(r['kind'], 'sudo_activity')
        self.assertEqual(set(r), {'kind', 'id', 'timestamp'})
        self.assertIsNone(project(self.row('sudo', 'Verify basic credentials')))
        self.assertIsNone(project(self.row('sudo', 'Retrieve Group by ID')))
        self.assertIsNone(project(self.row('other', 'Reading config')))
    def test_process_fallback(self):
        row = self.row('sudo', 'Reading config')
        row['processImagePath'] = None
        row['process'] = 'sudo'
        self.assertEqual(project(row)['kind'], 'sudo_activity')
    def test_login_indicators(self):
        self.assertEqual(project(self.row('sshd','Failed password for privateuser'))['kind'],'ssh_failure')
        self.assertEqual(project(self.row('sshd','Accepted publickey for privateuser'))['kind'],'ssh_success')
        self.assertEqual(project(self.row('loginwindow','com.apple.sessionDidLogin'))['kind'],'session_login')
    def test_gatekeeper(self):
        self.assertEqual(project(self.row('syspolicyd','assessment denied'))['kind'],'gatekeeper_rejection')
        self.assertIsNone(project(self.row('syspolicyd','ordinary activity')))
    def test_xprotect(self):
        self.assertEqual(project(self.row('XProtectService','malware detected'))['kind'],'malware_indicator')
    def test_dedup(self):
        a=project(self.row('sudo','COMMAND=first'))
        b=project(self.row('sudo','COMMAND=second'))
        self.assertEqual(a['id'],b['id'])
    def test_invalid(self):
        self.assertIsNone(project({'process':'sudo','eventMessage':'COMMAND=x','timestamp':'bad'}))
        self.assertIsNone(project(self.row('other','malware detected')))
        self.assertIsNone(project(None))

if __name__=='__main__': unittest.main()
