# Project notebooks

Run Jupyter from the project root in an environment containing the core requirements and `jupyterlab`. The notebooks locate the repository from either the root or the notebooks directory. If the fixture is missing, run `python -m scripts.generate_demo_data`. Notebook outputs are generated when executed.

For Colab, upload or mount the repository, change the working directory to the project root, and run `%pip install -r requirements.txt`. Restart the kernel after installing dependencies. Install the corresponding optional requirements for the PyTorch reconstruction and Keras forecasting notebooks. The optional text model requires a locally available model path and runs independently of the TF-IDF example.
