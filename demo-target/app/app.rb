def f(x)
  eval(x)
  system(x)
  Marshal.load(x)
  YAML.load(x)
end
