from setuptools import setup, find_packages

setup(
    name="cloudaudit",
    version="1.0.0",
    description="Enterprise AWS Multi-Account Audit Tool with AI Analysis",
    author="Crescix",
    python_requires=">=3.11",
    packages=find_packages(),
    install_requires=open("requirements.txt").read().splitlines(),
    entry_points={
        "console_scripts": [
            "cloudaudit=cloudaudit.cli:cli",
        ],
    },
    include_package_data=True,
    package_data={"cloudaudit": ["../templates/*.j2"]},
)
