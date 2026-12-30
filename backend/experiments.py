"""Opt-in CPU experiments. Imports are delayed until explicitly requested."""
import re

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import average_precision_score, mean_absolute_error, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .analysis import NUMERIC, frame


def text_analysis(messages, focus=0, local_model=None):
    """Find similar messages using local embeddings or a fitted TF-IDF model."""
    if not messages or not 0 <= focus < len(messages):
        raise ValueError("Select a reference message within a nonempty dataset")
    cleaned = [" ".join(re.findall(r"[\w]+", message.lower())) or "empty" for message in messages]
    vectorizer = TfidfVectorizer(token_pattern=r"(?u)\b\w+\b", max_features=1000)
    sparse = vectorizer.fit_transform(cleaned)
    selected = sparse[focus].toarray()[0]
    terms = vectorizer.get_feature_names_out()
    keywords = [str(terms[index]) for index in selected.argsort()[::-1][:8] if selected[index] > 0]
    method = "tf-idf"
    if local_model:
        try:
            from sentence_transformers import SentenceTransformer
            model = SentenceTransformer(local_model, device="cpu", local_files_only=True)
            embeddings = model.encode(cleaned, normalize_embeddings=True)
            similarities = embeddings @ embeddings[focus]
            method = "sentence-transformers"
        except (ImportError, OSError, ValueError):
            similarities = (sparse @ sparse[focus].T).toarray().ravel()
    else:
        similarities = (sparse @ sparse[focus].T).toarray().ravel()
    neighbors = [{"index": int(i), "similarity": float(similarities[i]), "message": messages[i]}
                 for i in similarities.argsort()[::-1] if i != focus][:10]
    return {"method": method, "keywords": keywords, "neighbors": neighbors}


def reconstruction_model(width):
    from torch import nn
    return nn.Sequential(nn.Linear(width, 16), nn.ReLU(), nn.Linear(16, 3),
                         nn.Linear(3, 16), nn.ReLU(), nn.Linear(16, width))


def autoencoder(events, weights_path, epochs=15):
    """Fit on normal reference rows and score an unseen labeled holdout."""
    import torch
    torch.manual_seed(42)
    torch.set_num_threads(2)
    df = frame(events)
    df = df[df["ground_truth_label"].isin(["normal", "unusual"])]
    labels = df["ground_truth_label"].eq("unusual").to_numpy()
    if min(sum(labels), sum(~labels)) < 15 or not 1 <= epochs <= 100:
        raise ValueError("Autoencoder requires at least 15 examples of each label and 1–100 epochs")
    reference, holdout = train_test_split(np.arange(len(df)), test_size=.25, stratify=labels, random_state=42)
    train, valid = train_test_split(reference[~labels[reference]], test_size=.2, random_state=42)
    values = df[NUMERIC].to_numpy()
    scaler = StandardScaler().fit(values[train])
    tensor = torch.tensor(scaler.transform(values), dtype=torch.float32)
    model = reconstruction_model(tensor.shape[1])
    optimizer = torch.optim.Adam(model.parameters(), lr=.005)
    history = []
    for _ in range(epochs):
        loss_value = 0
        for indexes in torch.randperm(len(train)).split(128):
            batch = tensor[train[indexes.numpy()]]
            loss = (model(batch) - batch).square().mean()
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()
            loss_value += float(loss.detach()) * len(batch)
        with torch.no_grad():
            validation_loss = float((model(tensor[valid]) - tensor[valid]).square().mean())
        history.append({"training_loss": loss_value / len(train), "validation_loss": validation_loss})
    with torch.no_grad():
        scores = (model(tensor) - tensor).square().mean(dim=1).numpy()
    threshold = float(np.quantile(scores[valid], .95))
    torch.save({"weights": model.state_dict(), "mean": scaler.mean_.tolist(),
                "scale": scaler.scale_.tolist(), "threshold": threshold}, weights_path)
    return {"history": history, "threshold": threshold, "test_rows": len(holdout),
            "roc_auc": roc_auc_score(labels[holdout], scores[holdout]),
            "average_precision": average_precision_score(labels[holdout], scores[holdout]),
            "holdout_scores": scores[holdout].tolist()}


def reconstruction_scores(events, weights_path):
    """Load locally trained weights and return scores for a compatible batch."""
    import torch
    artifact = torch.load(weights_path, map_location="cpu", weights_only=True)
    values = frame(events)[NUMERIC].to_numpy()
    tensor = torch.tensor((values - artifact["mean"]) / artifact["scale"], dtype=torch.float32)
    model = reconstruction_model(tensor.shape[1])
    model.load_state_dict(artifact["weights"])
    model.eval()
    with torch.no_grad():
        errors = (model(tensor) - tensor).square().mean(dim=1).tolist()
    return sorted([{"event_id": row["id"], "score": score, "flagged": score > artifact["threshold"],
                    "algorithm": "autoencoder"} for row, score in zip(events, errors)],
                  key=lambda item: item["score"], reverse=True)


def lstm_forecast(counts, window=6, epochs=12, model_path=None):
    """Chronological one-step comparison against a persistence baseline."""
    import tensorflow as tf
    tf.keras.utils.set_random_seed(42)
    counts = np.asarray(counts, dtype=np.float32)
    if len(counts) < window * 5:
        raise ValueError("Temporal experiment needs at least five windows")
    split = int(len(counts) * .8)
    baseline_mean = float(counts[:split].mean())
    scale = max(float(counts[:split].std()), 1.)
    x = np.stack([(counts[i-window:i] - baseline_mean) / scale for i in range(window, len(counts))])[..., None]
    y = (counts[window:] - baseline_mean) / scale
    cut = split - window
    valid = int(cut * .85)
    model = tf.keras.Sequential([tf.keras.Input((window, 1)), tf.keras.layers.LSTM(12),
                                 tf.keras.layers.Dense(1)])
    model.compile(optimizer="adam", loss="mae")
    history = model.fit(x[:valid], y[:valid], validation_data=(x[valid:cut], y[valid:cut]),
                        epochs=epochs, verbose=0, shuffle=False)
    predictions = model(x[cut:], training=False).numpy().ravel() * scale + baseline_mean
    if model_path is not None:
        model.save(model_path)
    return {"test_mae": mean_absolute_error(counts[split:], predictions),
            "persistence_mae": mean_absolute_error(counts[split:], counts[split-1:-1]),
            "history": history.history, "predictions": predictions.tolist()}
