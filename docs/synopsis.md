# Project synopsis

CyberHunt AI addresses the work of sorting high-volume security logs into reviewable historical evidence. Incoming logs differ in structure, with varying timestamp formats and fields. Analysts need consistent filtering, a record of transformations, and a way to preserve the evidence they use in an investigation.

A manual workflow commonly uses spreadsheets, ad hoc scripts and separate documents. CyberHunt AI combines that workflow in a local application with a normalized event schema, versioned classifier records, unsupervised scoring, entity-and-time correlation, and report generation. Raw event data remains available for comparison with each normalized record. Analysts decide which leads warrant review and record their findings.

The academic objective is to compare supervised prediction, clustering, reconstruction or density-based rarity, and rule-based correlation on openly documented inputs. Synthetic events support a repeatable viva and integrity tests. A local web stack and SQLite make the core project feasible without paid APIs or GPU access. Optional deep-learning notebooks extend the comparison with explicit reference and holdout partitions.

Primary references include the original [CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html), [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset), and [LogHub data collection](https://github.com/logpai/loghub). The implementation uses model definitions and evaluation metrics documented by [scikit-learn](https://scikit-learn.org/stable/user_guide.html).
