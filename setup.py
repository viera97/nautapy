from io import open
from os import path

from setuptools import find_packages, setup


here = path.abspath(path.dirname(__file__))


def get_about():
    scope = {}
    about_file = path.join(here, "nautapy", "__about__.py")
    with open(about_file, encoding="utf-8") as fp:
        exec(compile(fp.read(), about_file, "exec"), scope)
    return scope


def get_requirements(env="base.txt"):
    req_file = path.join(here, "requirements", env)
    with open(req_file, encoding="utf-8") as fd:
        requirements = []
        for line in fd.readlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("-r"):
                _, _env = line.split(None, 1)
                requirements += get_requirements(_env.strip())
            else:
                requirements.append(line)
        return requirements


def get_readme():
    """Get the long description from the README file."""
    with open(path.join(here, "README.md"), encoding="utf-8") as f:
        return f.read()


about = get_about()

setup(
    name=about["__name__"],
    version=about["__version__"],
    description=about["__description__"],
    long_description=get_readme(),
    long_description_content_type="text/markdown",
    url=about["__url__"],
    author=about["__author__"],
    author_email=about["__email__"],
    classifiers=[
        "Topic :: Internet",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
    ],
    keywords="nauta portal cautivo",
    python_requires=">=3.8",
    packages=find_packages(exclude=("test", "test.*")),
    install_requires=get_requirements(),
    entry_points={
        "console_scripts": [about["__cli__"] + "=nautapy.cli:main"],
    },
    scripts=[
        'bin/run-connected',
    ]
)
