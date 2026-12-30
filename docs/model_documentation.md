# Model methods

Numerics receive log1p transformation and scaling. Categorical inputs receive bounded one-hot encoding. Feature generation also records prior 10-minute source counts, category recurrence and source traffic averages while excluding records at the current timestamp. Classifiers also use a unigram/bigram TF-IDF representation of messages. Label fields are kept out of direct model inputs. Content and other fields can still encode label proxies, so inspect features before interpreting results.

Logistic regression, decision tree, random forest and optional XGBoost predict supported classes. The demo splits complete hours chronologically into training, validation and test partitions. If incident IDs and timestamps are available, the implementation checks for incidents crossing partitions. Conventional labeled datasets without that combination use a stratified seeded split. Preprocessing fits on training records. Validation and testing evaluate unchanged pipelines.

K-Means and DBSCAN use scaled event features. Noise points have cluster ID −1. Silhouette and Davies–Bouldin are calculated only with enough distinct groups. PCA coordinates are for inspection. Isolation Forest produces in-sample rarity scores while novelty LOF scores records across two held-out folds. Anomaly metrics use explicit normal/unusual labels when present. Correlation evaluates labeled-event coverage and does not use labels to build groups.

Classifiers expose global coefficient magnitude or impurity-based importance, probabilities, and the underlying evidence. Similar-message search ranks TF-IDF cosine similarity by default. A locally cached Sentence Transformers model can supply semantic vectors without initiating a download.

The PyTorch notebook trains a reconstruction model on reference normals and calibrates its threshold with validation normals. Its ROC-AUC and average precision use a separate labeled holdout. The TensorFlow notebook compares chronological count forecasting with persistence. Neither experiment is required for the core application.
