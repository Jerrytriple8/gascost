from setuptools import setup, find_packages

setup(
    name="gascost",
    version="0.1.0",
    description="EVM gas cost estimator from bytecode analysis",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=["rich>=13"],
    entry_points={
        "console_scripts": [
            "gascost=gascost.cli:main",
        ],
    },
)
