ARG BUILD_FROM
FROM $BUILD_FROM

WORKDIR /opt/iconic_installer
COPY bundle.json /opt/iconic_installer/bundle.json
COPY run.py /opt/iconic_installer/run.py

CMD [ "python3", "/opt/iconic_installer/run.py" ]
