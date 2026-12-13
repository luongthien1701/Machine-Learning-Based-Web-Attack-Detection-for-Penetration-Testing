"""Start the local training app, WAMM proxy and dashboard together."""
import argparse
from pathlib import Path
import sys
import threading
import time
from http.server import ThreadingHTTPServer

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'WAMM_Server'))
from detector import WammDetector
from waf_monitor import AlertStore, make_proxy_handler, make_dashboard_handler
from server import LabState, make_handler


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--mode',choices=['monitor','block'],default='monitor')
    ap.add_argument('--app-port',type=int,default=8080)
    ap.add_argument('--proxy-port',type=int,default=8088)
    ap.add_argument('--dashboard-port',type=int,default=8081)
    ap.add_argument('--threshold',type=float,default=.8)
    ap.add_argument('--run-dir',type=Path,default=ROOT/'WAMM_Server/model_output')
    args=ap.parse_args()
    if not 0<=args.threshold<=1:ap.error('threshold must be in 0..1')
    if len({args.app_port,args.proxy_port,args.dashboard_port})!=3:ap.error('Use three different ports')
    for port in [args.app_port,args.proxy_port,args.dashboard_port]:
        if not 1<=port<=65535:ap.error('Port must be in 1..65535')
    servers=[]
    try:
        app=ThreadingHTTPServer(('127.0.0.1',args.app_port),make_handler(LabState(ROOT/'WAMM_Lab/data')))
        servers.append(app)
        detector=WammDetector(args.run_dir)
        store=AlertStore(ROOT/'WAMM_Lab/logs'/args.mode/'alerts.db',ROOT/'WAMM_Lab/logs'/args.mode/'alerts.jsonl')
        target=f'http://127.0.0.1:{args.app_port}'
        proxy=f'http://127.0.0.1:{args.proxy_port}'
        dashboard=f'http://127.0.0.1:{args.dashboard_port}'
        config=dict(proxy_url=proxy,target_url=target,dashboard_url=dashboard,
                    demo_url=proxy,mode=args.mode,model=detector.model_name,classes=detector.classes,
                    representation=detector.mode,quality_targets_met=detector.quality_targets_met)
        servers.append(ThreadingHTTPServer(('127.0.0.1',args.proxy_port),make_proxy_handler(detector,store,target,args.mode,args.threshold,True)))
        servers.append(ThreadingHTTPServer(('127.0.0.1',args.dashboard_port),make_dashboard_handler(store,(ROOT/'WAMM_Server/dashboard.html').read_bytes(),config)))
    except (OSError,ValueError,FileNotFoundError) as exc:
        for server in servers:server.server_close()
        raise SystemExit(f'Cannot start lab: {exc}\nClose the previous lab/proxy or choose different ports. No running service was stopped.')
    threads=[]
    for server in servers:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();threads.append(thread)
    print(f'WAMM LAB  |  {args.mode.upper()}  |  threshold > {args.threshold:.0%}',flush=True)
    print(f'Open web: {proxy}\nDashboard: {dashboard}\nDirect unprotected lab: {target}\nCtrl+C to stop.',flush=True)
    try:
        while True:time.sleep(.5)
    except KeyboardInterrupt:pass
    finally:
        for server in servers:server.shutdown();server.server_close()
        for thread in threads:thread.join(timeout=3)


if __name__=='__main__':main()
