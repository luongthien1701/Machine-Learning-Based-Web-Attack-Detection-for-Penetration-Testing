"""Run numeric/text/hybrid ablations with identical splits and search budget."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from class_policy import DATASET_NAME


def main():
    base=Path(__file__).resolve().parent
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--data-dir',type=Path,default=base/DATASET_NAME)
    ap.add_argument('--output',type=Path,default=base/'experiments_five_class_onehot')
    ap.add_argument('--resume',action='store_true')
    args,extra=ap.parse_known_args()
    if any(value.split('=')[0] in ('--stage','--representation') for value in extra):
        ap.error('Comparison is validation-only and controls representation')
    rows=[]
    for representation in ('numeric','text','hybrid'):
        run=args.output/representation
        cmd=[sys.executable,str(base/'train.py'),'--data-dir',str(args.data_dir),
             '--output',str(run),'--representation',representation,*extra]
        if args.resume:cmd.append('--resume')
        subprocess.run(cmd,check=True)
        selection=json.loads((run/'selection.json').read_text())
        trials=json.loads((run/'search_results.json').read_text())
        for trial in trials:
            rows.append({'representation':representation,**trial})
    winner=max(rows,key=lambda r:tuple(r['score']))
    result={'selected_representation':winner['representation'],'selected_model':winner['model'],
            'selected_trial':winner['trial'],'quality_targets_met':winner['score'][0],
            'criterion':'same validation selection half; quality constraints then macro F2',
            'test_used_for_selection':False,'results':rows}
    (args.output/'comparison.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    print('Selected:',result['selected_representation'],result['selected_model'],
          'quality targets met:',result['quality_targets_met'],flush=True)


if __name__=='__main__':main()
