import csv
from sklearn.linear_model import LogisticRegression
import numpy as np

CSV_FILE = "training_data.csv"

def save_training_sample(features: dict, label: int):
    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(list(features.values()) + [label])

def train_model():
    X, y = [], []
    with open(CSV_FILE, newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            *feat, label = row
            X.append([float(x) for x in feat])
            y.append(int(label))
    model = LogisticRegression(max_iter=1000)
    model.fit(np.array(X), np.array(y))
    print("Model trained. Coefficients:")
    print(model.coef_)
    print("Intercept:", model.intercept_)