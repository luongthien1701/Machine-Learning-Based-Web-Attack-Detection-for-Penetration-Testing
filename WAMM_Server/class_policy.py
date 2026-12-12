"""Five-class labels for the portable dataset."""
CLASSES = ['Normal', 'OS Command Injection', 'Path Traversal', 'SQL Injection', 'XSS']
DATASET_NAME = 'dataset_five_class_onehot_20261212'
MODEL_NAME = 'model_output_five_class_onehot_20261212'


def target_onehot(labels):
    import numpy as np
    labels = np.asarray(labels)
    if not np.issubdtype(labels.dtype, np.integer) or not set(np.unique(labels)) <= set(range(len(CLASSES))):
        raise ValueError('Expected five-class integer labels 0..4')
    return np.eye(len(CLASSES), dtype=np.uint8)[labels]
