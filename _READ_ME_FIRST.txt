===================================================================
         FAKHER ASSEMBLY PROXY - iOS 1.132.10
===================================================================

KHATOWAT 3LA TARTIB:

1. INSTALL_PYTHON.bat   (mera wa7da)
   -> ynzel w ythabet Python 3.12 automatically
   -> SEKKER CMD mn ba3d, w FTAH wa7ed JDID

2. FIREWALL_FIX.bat     (mera wa7da, as Admin)
   -> right-click -> Run as administrator
   -> zid firewall rule l port 7777

3. START.bat            (kol mera)
   -> yshaghel l proxy

4. CHECK.bat            (bash tcheck)
   -> ybin IP + port + status


PHONE SETUP:
-----------------------------------------------------

  WiFi -> Shabka -> HTTP Proxy -> Manual
  Server: IP dyal PC
  Port:   7777

  Thabet CA cert fe phone (MOHIM):
    - Safari -> http://mitm.it
    - Apple -> Allow -> Settings -> Profile -> Install
    - Settings -> General -> About -> Certificate Trust
      -> fa33el mitmproxy


ILA KHASSEK TBDEL FILE ASSEMBLY:
-----------------------------------------------------

  1. bdel: source/Assembly-CSharp-patch-BASE.bytes
  2. shaghel: python build_assembly.py
  3. shaghel: START.bat


L LOGS LI KHASSEK TCHOUF:
-----------------------------------------------------

  OK:  "fileinfo codepatch row replaced"
       "SERVED ASSEMBLY locally: gzip X bytes (HTTP 200)"

  WALOU: L game maka3eb3ch l proxy
         -> test mn safari: http://mitm.it

===================================================================
