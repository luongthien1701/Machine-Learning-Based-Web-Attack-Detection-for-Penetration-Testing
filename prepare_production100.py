import sys,json,sqlite3,hashlib,collections
from pathlib import Path
p=Path('WAMM_5class_Colab').resolve()
sys.path.insert(0,str(p))
from features import extract_features
from categorical_pipeline import categorical_values,load_encoder,NUMERIC_COLUMNS
from text_pipeline import text_document
import joblib,numpy as np
from scipy import sparse
d=p/'dataset_five_class_onehot_20261212'
db=sqlite3.connect(Path('Archive_Other_Attacks/wamm_hybrid_602020/supplement_20261207/dataset/corpus.sqlite').resolve().as_uri()+'?mode=ro',uri=True)
pool={}
counts=collections.Counter()
for rid,fam,m,raw in db.execute("select id,family,metadata,analysis_request from records where source='production_modsecurity' and parser_review='' and part='weak_label_review'"):
    rules=json.loads(m)['rule_ids']
    tags=[k for k,ok in [(1,any(i.startswith('932') for i in rules)),(2,bool({'930100','930110'}&set(rules))),(3,any(i.startswith('942') for i in rules)),(4,any(i.startswith('941') for i in rules))] if ok]
    if not tags:continue
    counts[fam]+=1
    key=hashlib.sha256(raw.encode()).hexdigest()
    if key in pool:continue
    pool[key]=(rid,fam,rules,tags,raw)

names=json.loads((d/'cache_info.json').read_text())['classes']
seen=set()
chosen=[]
for label in [4,2,1,3]:
    rows=[(k,*v) for k,v in pool.items() if label in v[3] and v[1] not in seen]
    for group,n,rank in [('common',8,lambda r:-counts[r[2]]),('rare',7,lambda r:counts[r[2]]),('overlap',5,lambda r:-len(r[4])),('unusual',5,lambda r:-len(r[5]))]:
        start=len(chosen)
        for r in sorted(rows,key=lambda r:(rank(r),r[0])):
            k,rid,fam,rules,tags,raw=r
            if fam in seen or (group in ('common','rare') and len(tags)>1):continue
            f,_=extract_features(raw)
            if not {1:f['any_shell_operator_and_command'],2:f['any_traversal'],3:f['any_sql_keyword']+f['any_sql_boolean']+f['any_sql_comment'],4:f['any_xss_strong']+f['any_html_tag']}[label]:continue
            seen.add(fam)
            chosen.append((dict(id=rid,sha256=k,reference=names[label],group='singleton' if group=='common' and counts[fam]==1 else group if group!='overlap' or len(tags)>1 else 'multi_rule' if len(rules)>1 else 'single_rule',family_count=counts[fam],candidates=[names[i] for i in tags],rules=rules),raw,[f[c] for c in NUMERIC_COLUMNS]))
            if len(chosen)-start==n:break
        print(label,group,len(chosen)-start,flush=True)
print(len(chosen))
assert len(chosen)==100
meta,raws,num=zip(*chosen)
x=sparse.hstack([sparse.csr_matrix(np.array(num,dtype='float32')),load_encoder(d).transform([categorical_values(r) for r in raws]),joblib.load(d/'text_preprocessor.joblib').transform([text_document(r) for r in raws])],format='csr')
assert x.shape==(100,12281) and np.isfinite(x.data).all()
np.savez_compressed('WAMM_production_100.npz',data=x.data,indices=x.indices,indptr=x.indptr,shape=x.shape,meta=json.dumps(meta),hashes=json.dumps({n:hashlib.sha256((d/n).read_bytes()).hexdigest() for n in ['text_preprocessor.joblib','categorical_preprocessor.joblib']}))
print(collections.Counter(r['group'] for r in meta))

assert len(set(r['sha256'] for r in meta))==100
for g in ['common','rare']:
    print(g,sorted(r['family_count'] for r in meta if r['group']==g))
