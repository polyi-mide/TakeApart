class Result(object):
    def __init__(self, **kwargs):
        self.offset = 0
        self.size = 0
        self.description = ""
        self.module = ""
        self.file = None
        self.valid = True
        self.display = True
        self.extract = True
        self.plot = True
        self.name = None
        for k, v in kwargs.items():
            setattr(self, k, v)
