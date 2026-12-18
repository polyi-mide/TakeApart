import ast
import operator as op
import sys


class MathExpression(object):
    OPERATORS = {
        ast.Add: op.add, ast.UAdd: op.add, ast.USub: op.sub, ast.Sub: op.sub,
        ast.Mult: op.mul, ast.Div: op.truediv, ast.Pow: op.pow, ast.BitXor: op.xor,
    }

    def __init__(self, expression):
        self.expression = expression
        self.value = None
        if expression:
            try:
                self.value = self.evaluate(self.expression)
            except KeyboardInterrupt:
                raise
            except Exception:
                pass

    def evaluate(self, expr):
        return self._eval(ast.parse(expr).body[0].value)

    def _eval(self, node):
        if isinstance(node, ast.Constant):
            return node.value
        elif isinstance(node, ast.operator):
            return self.OPERATORS[type(node.op)]
        elif isinstance(node, ast.UnaryOp):
            return self.OPERATORS[type(node.op)](0, self._eval(node.operand))
        elif isinstance(node, ast.BinOp):
            return self.OPERATORS[type(node.op)](self._eval(node.left), self._eval(node.right))
        else:
            raise TypeError(node)


def warning(msg):
    sys.stderr.write("\nWARNING: " + msg + "\n")
